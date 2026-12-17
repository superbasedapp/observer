package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/ownagent"
)

// schema_meta keys holding the per-table push cursor (the highest table id /
// sessions.rowid already shipped to the org server). Using insertion-ordered
// ids — not event timestamps — means backfilled rows, which receive fresh
// high ids regardless of their event time, are still captured by a later push.
const (
	pushCursorKeySessions    = "org_push_cursor_sessions"
	pushCursorKeyActions     = "org_push_cursor_actions"
	pushCursorKeyAPITurns    = "org_push_cursor_api_turns"
	pushCursorKeyTokenUsage  = "org_push_cursor_token_usage" //nolint:gosec // G101: schema_meta cursor key name, not a credential.
	pushCursorKeyGuardEvents = "org_push_cursor_guard_events"
	pushCursorKeyOTelContent = "org_push_cursor_otel_content"
	pushCursorKeyMCPRelay    = "org_push_cursor_mcp_relay"
	// pushCursorKeyLimitSnapshots (PushCursor.LimitSnapshots, lane F-WIRE)
	// is declared in limitgauge.go: its schema_meta key spells the snapshot
	// table's name, which the privacy sentinel forbids in any string literal
	// of this file.

	// lastPushPayloadKey holds the JSON of the most recent successfully-pushed
	// envelope (the content-free rollup, exactly as marshalled before gzip), so
	// the dashboard can show the developer precisely what was shared. Overwritten
	// each successful push; cleared on unenrol.
	lastPushPayloadKey = "org_last_push_payload"
	// pushBreakerUntilKey / pushBreakerReasonKey hold the OPEN-CIRCUIT record
	// for the ErrBatchTooLarge breaker (orgclient.oversizedBatchBackoff). The
	// breaker is a deterministic local condition — a composed envelope larger
	// than the accepted limit — so retrying it aggressively only burns CPU/RAM
	// (the 2026-08-26 host-crash amplifier). Parking is correct, but a silent
	// park means telemetry stops with no operator-visible cause, so the state is
	// PERSISTED here: `observer org push-status` and the dashboard run in
	// different processes from the daemon that opened the circuit.
	pushBreakerUntilKey  = "org_push_breaker_until"
	pushBreakerReasonKey = "org_push_breaker_reason"
	// orgPolicyETagKey holds the ETag of the last verified policy bundle
	// (guard spec §14.2) so the hourly poll sends If-None-Match and an
	// unchanged bundle costs a 304 instead of a re-download + re-verify.
	orgPolicyETagKey = "org_policy_bundle_etag"
)

// Org-tier observability push bounds (obs-org-tier plan §4). T1/T4 recompute a
// recent window; T2/T3 cap the per-push row count (windowed-recompute v1 — the
// server upserts by composite key, so a re-pushed window is idempotent).
const (
	obsOrgWindowDays = 7
	obsOrgRowCap     = 5000
	// pushEnvelopeBudgetReserve leaves room for envelope field names,
	// separators, cursors, and identity strings after per-row estimates.
	// orgclient still enforces the exact serialized length before sending.
	pushEnvelopeBudgetReserve = 64 << 10

	// pushEnvelopeCursorSlack is the headroom the CURSOR wires leave below
	// max. Their per-row jsonSize is exact for the row's own JSON but
	// excludes the array commas BETWEEN rows and the envelope's top-level
	// keys — caught live 2026-08-27: a 1,371-row backlog drain composed
	// est just under the 1 MiB cap and serialized 693 bytes OVER it, so
	// the client's exact-size check (correctly) refused the batch and the
	// push breaker paused the loop. 16 KiB covers the comma-per-row error
	// out past 10k rows plus the envelope scaffolding, and stays well
	// under pushEnvelopeBudgetReserve so snapshot wires still yield more
	// room than cursor wires, preserving the spine's priority order.
	pushEnvelopeCursorSlack = 16 << 10
)

// ObsOrgProviders is the obs→org bridge: the host binds these funcs at the obs
// wiring point (cmd/observer/obs_wire.go) over reads that internal/obs OWNS
// (internal/obs/store), returning plain orgcontract rows. internal/store never
// imports internal/obs — the coupling is exactly these four removable funcs
// (rule #4). A nil func means that tier is unavailable (no_obs / obs disabled).
type ObsOrgProviders struct {
	Summaries func(ctx context.Context, windowDays int) ([]orgcontract.ObsSummaryRow, error)                     // T1
	Spans     func(ctx context.Context, cur orgcontract.ObsCursor, max int) (orgcontract.ObsSpanBatch, error)    // T2
	Content   func(ctx context.Context, cur orgcontract.ObsCursor, max int) ([]orgcontract.ObsContentRow, error) // T3
	EvalRuns  func(ctx context.Context, windowDays int) ([]orgcontract.ObsEvalRow, error)                        // T4
	// EndUserSpend is the T5 per-end-user spend aggregate (org-budget
	// guardrails plan §2.1). End-user id is PII, so the host composes it
	// ONLY under ObsSummary && shipsRawContent(). nil when obs is compiled
	// out (no_obs) or the provider isn't wired.
	EndUserSpend func(ctx context.Context, windowDays int) ([]orgcontract.ObsEndUserSpendRow, error) // T5 (PII, gated)

	// Admission is the T6 input-admission provider (Plane-A admission org
	// tier, gap-audit 2026-07-10 §2.1 / #1a): the window's verdict events +
	// the policy snapshots they reference. The verdict PII/prose columns
	// (Tenant/EndUser/ReasonExcerpt) ride raw out of the provider; the host
	// strips them under !shipsRawContent() exactly like the other content
	// tiers (policy Body always ships — it is admin-authored config). nil when
	// obs is compiled out (no_obs) or the provider isn't wired.
	Admission func(ctx context.Context, cur orgcontract.ObsCursor, max int) (orgcontract.ObsAdmissionBatch, error) // T6

	// EvalItems is the T7 per-item eval provider (Plane-A eval-run detail org
	// tier, gap-audit 2026-07-10 §1 / §2.2 / §6): the window's per-item eval
	// scores joined to their run/dataset/item for identity + content. The item
	// content excerpts (input/expected/output/rationale) ride raw out of the
	// provider; the host strips them under !shipsRawContent() exactly like the
	// other content tiers (the content_hash always ships). nil when obs is
	// compiled out (no_obs) or the provider isn't wired.
	EvalItems func(ctx context.Context, cur orgcontract.ObsCursor, max int) (orgcontract.ObsEvalItemBatch, error) // T7
	// Egress is the T8 egress-routing decision provider (W5.3): what the
	// node's compiled routing policy decided for outbound model/provider
	// calls. nil when obs is compiled out or the tier is off.
	Egress func(ctx context.Context, cur orgcontract.ObsCursor, max int) (orgcontract.ObsEgressBatch, error) // T8
}

// SecurityOrgProviders is the security pillar's org wire seam (security plan
// 7.4, lane SEC-E2), the ObsOrgProviders precedent: plain funcs the cmd layer
// binds (cmd/observer/security_orgpush.go) only while the `security` module
// is active, each returning orgcontract rows read through
// internal/store/secorgrows.go, so this file names no sec_* table. The zero
// value composes nothing, and the envelope stays byte-identical.
type SecurityOrgProviders struct {
	// Level resolves this push's security share level and whether the node
	// holds the org dedupe key (ResolveSecurityShare). nil: no security row.
	Level func(ctx context.Context, share ShareOptions) SecurityShare
	// Posture composes the day's posture row over the projects inside scope
	// (the push's project allow and deny lists); ok=false reports nothing.
	Posture func(ctx context.Context, day string, scope SecurityScope) (row orgcontract.SecurityPostureRow, ok bool, err error)
	// Findings reads the finding rows of the projects inside scope,
	// unstripped, at most max.
	Findings func(ctx context.Context, max int, scope SecurityScope) ([]orgcontract.SecurityFindingRow, error)
	// ChangeRecords reads the AI change record rows of the projects inside
	// scope, unstripped, at most max (lane SEC-F2A binds
	// SelectChangeRecordRows while security.provenance is selected).
	ChangeRecords func(ctx context.Context, max int, scope SecurityScope) ([]orgcontract.AIChangeRecordRow, error)
	// ChangeRecordsLive reports whether the change record producer runs
	// now (the provenance loop is up). While it reports false the family
	// is skipped, not sent empty, so its snapshot gate is never committed
	// on an empty family before the loop starts (audit finding F6). nil
	// means always live.
	ChangeRecordsLive func() bool
}

// PushCursor is the agent's per-table push position. Each field is the
// highest row id (sessions: rowid) already accepted by the server. Rows above
// it are candidates for the next batch.
type PushCursor struct {
	Sessions    int64
	Actions     int64
	APITurns    int64
	TokenUsage  int64
	GuardEvents int64
	OTelContent int64
	// MCPRelay is the node relay chain's seq high-water mark (Agent Access
	// P4 W4e): the per-record MCPRelayEvents wire is a cursor wire like
	// GuardEvents, read through the internal/mcprelay/record seam so this
	// file names no relay table.
	MCPRelay int64
	// LimitSnapshots is the node's rate-limit snapshot id high-water mark
	// (lane F-WIRE): the per-session SessionLimitSnapshots wire is a cursor
	// wire whose rows are COALESCED to the newest per (session, provider),
	// read through the internal/store/limitgauge.go seam so this file names
	// no snapshot table. Every id at or below it was shipped, superseded by a
	// shipped newer row for the same key, or unlinked (never shippable).
	LimitSnapshots int64
}

// PushBatch is one batch of content-free rows read from the agent DB, plus the
// cursor the agent should persist if the server accepts it.
//
// EVERY slice field here is a "wire family" and MUST be composed under the
// envelope budget — the six cursor wires through the fits() guard, every
// snapshot/aggregate wire through fitRows(budget, …) or its gate-aware wrapper
// fitSnapshot. A new slice field added without budget handling is precisely the
// 2026-08-26 host-crash defect, so TestPushBatchWireFamiliesAllBudgeted fails by
// name until the new family is registered in the composed-envelope sentinel.
//
// Each snapshot family is ALSO classified by the Track R2 change-detection gate
// (internal/store/orgsnapgate.go): either guarded by s.snapChanged so an
// unchanged family costs one O(1) probe instead of a full recompute, or
// explicitly recorded as ungated with a reason. TestSnapGateCoversEveryGatedWire
// fails by name on an unclassified new family.
type PushBatch struct {
	// Full reports that a cursor lane stopped on the byte budget with rows
	// still waiting above the new cursor (2026-10-02 budget-latency arc,
	// P3): the push loop pushes again shortly instead of sleeping a whole
	// interval. Snapshot-wire trimming never sets it.
	Full       bool
	Cursor     PushCursor
	Sessions   []orgcontract.SessionRow
	Actions    []orgcontract.ActionRow
	APITurns   []orgcontract.APITurnRow
	TokenUsage []orgcontract.TokenUsageRow
	// Deletions are the TOMBSTONES (agent migration 141, lane R2-TOMB) for
	// cursor-wire rows the node deleted as a correction after pushing them,
	// and SessionManifests the `observer org resync --deletions` heal. Both
	// are composed by internal/store/orgpushtomb.go from node-local queues
	// this file never names (privacy sentinel), bounded with the re-send lane
	// to half the envelope, and acknowledged only after a 200 (Acks). They
	// are control items, not rows: counted by hasControl, not RowCount.
	Deletions        []orgcontract.PushDeletion
	SessionManifests []orgcontract.SessionManifest
	GuardEvents      []orgcontract.GuardEventRow
	OTelContent      []orgcontract.OTelContentRow
	// RoutingSummaries is the OPTIONAL §R19.4 aggregate, attached only
	// under ShareOptions.RoutingSummary. It rides along with row data
	// and does not affect cursors (the server upsert is idempotent).
	RoutingSummaries []orgcontract.RoutingSummaryRow
	// CacheSummaries is the OPTIONAL Arc 4 P5c cache-detail aggregate,
	// attached only under ShareOptions.CacheDetail and computed by
	// store.SelectCacheSummaries (which owns the node-local cache_events
	// read; this file names no cache_* table). Windowed-recompute +
	// server-upsert-idempotent, so it does not affect the per-table cursors.
	CacheSummaries []orgcontract.CacheSummaryRow
	// CodeintelSummaries is the OPTIONAL Arc 4 P5f codeintel-detail aggregate,
	// attached only under ShareOptions.CodeintelDetail and computed by
	// store.SelectCodeintelSummaries (which owns the node-local codeintel_*
	// read; this file names no codeintel_* table). Snapshot-recompute +
	// server-upsert-idempotent, so it does not affect the per-table cursors.
	CodeintelSummaries []orgcontract.CodeintelSummaryRow
	// ProcessSummaries is the OPTIONAL Arc 4 P5g process-detail aggregate,
	// attached only under ShareOptions.ProcessDetail and computed by
	// store.SelectProcessSummaries (which owns the node-local process_runs
	// read; this file names no process_* table). Windowed-recompute +
	// server-upsert-idempotent, so it does not affect the per-table cursors.
	ProcessSummaries []orgcontract.ProcessSummaryRow
	// SessionVerbositySummaries / SessionCacheSummaries / SessionProcesses
	// are the org-parity session-scoped enterprise wires (W3.1 / W2.1 /
	// W2.2), attached only under share.shipsRawContent() (FullContent ||
	// AdminManaged — deliberately NOT the teams-tier detail flags above;
	// session-scoped telemetry is per-developer detail the enterprise
	// posture treats as admin-visible-by-default). Computed by
	// store.SelectSessionVerbositySummaries / SelectSessionCacheSummaries /
	// SelectSessionProcessRows, which own the node-local reads — this file
	// names none of those tables (the privacy sentinel forbids it).
	// Windowed-recompute + server-upsert-idempotent; no cursor effect.
	SessionVerbositySummaries []orgcontract.SessionVerbosityRow
	SessionCacheSummaries     []orgcontract.SessionCacheRow
	SessionProcesses          []orgcontract.SessionProcessRow
	SessionNetworkEvents      []orgcontract.SessionNetworkEventRow
	// SessionProcessRollups / SessionProcessCaptureStats are the process
	// capture budget's org wire (layer O1): the rollup groups of the runs the
	// node counted but did not keep, and one counters row per session.
	// Composed by store.SelectSessionProcessRollupRows /
	// SelectSessionProcessCaptureStatsRows (processrolluporgrows.go), which
	// own the node-local reads; this file names neither table (the privacy
	// sentinel forbids it). Same shipsRawContent() tier as SessionProcesses;
	// windowed-recompute + server-upsert-replace; no cursor effect.
	SessionProcessRollups      []orgcontract.SessionProcessRollupRow
	SessionProcessCaptureStats []orgcontract.SessionProcessCaptureStatsRow
	// SessionCacheEvents is the PER-EVENT cache timeline (operator directive
	// item 6) — the same shipsRawContent() posture as SessionCacheSummaries
	// beside it, and deliberately NOT the teams-tier CacheDetail flag.
	// Composed by store.SelectSessionCacheEvents, which owns the node-local
	// read AND re-applies the gate itself; this file names no cache_* table
	// (the privacy sentinel forbids it). Windowed-recompute + upsert-
	// idempotent on the node's own event id scoped by pusher; no cursor
	// effect.
	SessionCacheEvents []orgcontract.SessionCacheEventRow
	// SessionTaskItems / SessionTaskTransitions are the W2 task-checklist
	// wires, attached only under ShareOptions.TaskDetail and computed by
	// store.SelectSessionTaskItems / SelectSessionTaskTransitions (which own
	// the node-local task_* read; this file names no such table — the privacy
	// sentinel forbids it). The per-item PROSE inside those rows carries a
	// SECOND gate (share.shipsRawContent(), passed into the Select), so a
	// task_detail-only node ships statuses and never the plan text.
	// Windowed-recompute + server-upsert-idempotent; no cursor effect.
	SessionTaskItems       []orgcontract.SessionTaskItemRow
	SessionTaskTransitions []orgcontract.SessionTaskTransitionRow
	// SessionToolAccounts is the W3 vendor-login observation wire, attached
	// only under ShareOptions.ToolAccountDetail and computed by
	// store.SelectSessionToolAccounts (which owns the node-local read; this
	// file names that table nowhere). The raw identity columns inside those
	// rows carry the SECOND shipsRawContent() gate (decision D2), so a
	// tool_account_detail-only node ships opaque account keys and never a
	// developer's vendor e-mail. Windowed-recompute + upsert-idempotent.
	SessionToolAccounts []orgcontract.SessionToolAccountRow
	// SessionHookActivity is the per-session hook liveness wire (surface-gap
	// DEC-5), attached only under ShareOptions.HookActivity and computed by
	// store.SelectSessionHookActivity (which owns the node-local read; this
	// file names that table nowhere). A content-level env class (the config
	// dir hash) inside those rows carries the SECOND shipsRawContent() gate.
	// Windowed-recompute + upsert-idempotent.
	SessionHookActivity []orgcontract.HookActivitySessionRow
	// SessionLOC / LOCDays are the Lines-of-Code aggregates (one row per
	// session x project root, and one per day x project root). Unlike the
	// session-scoped wires above they ride the DEFAULT metadata-only posture:
	// a count of lines authored is the same disclosure class as
	// SessionRow.TotalActions. The ONE field gated on shipsRawContent() is
	// each row's own language mix, decided at the call site below. Composed
	// by store.SelectSessionLOCSummaries / SelectLOCDaySummaries, which own
	// the node-local per-file read — this file names that table nowhere, and
	// the privacy sentinel forbids it here by name.
	SessionLOC []orgcontract.SessionLOCRow
	LOCDays    []orgcontract.LOCDayRow
	// SessionQuality is the per-session quality score (BL2-ORG): one row per
	// session the node's scorer wrote inside a trailing window on scored_at,
	// so a score that lands after its sessions row already shipped still
	// goes out. Derived numbers only - it rides the DEFAULT metadata posture
	// like SessionLOC. Composed by store.SelectSessionQualityRows in
	// sessionqualitysummary.go. Snapshot-recompute + server-upsert-idempotent
	// (newest scored_at wins); no cursor effect.
	SessionQuality []orgcontract.SessionQualityRow
	// CommitOwnership is commit ownership (lane F-PROJ): one row per (project
	// root, commit) this node's AI sessions contributed to inside a trailing
	// window on committed_at, plus identity-only rows for commits that fell
	// out of HEAD. Ids and counts ride the DEFAULT metadata posture like
	// SessionLOC, keyed by the commit-sha HASH; the commit subject and the
	// raw commit sha are gated on shipsRawContent() at the call site (review
	// 2026-09-29 finding 3). Composed by store.SelectCommitOwnershipRows in
	// commitownersummary.go, which reaches the node-local commit tables only
	// through their owning loaders - this file names none of them.
	// Snapshot-recompute + server-upsert-idempotent; no cursor effect.
	CommitOwnership []orgcontract.CommitOwnershipRow
	// DeliveryDays / PullRequests are the delivery wire (commit to PR to
	// merge, D-689; docs/plans/commit-pr-merge-tracking-plan-2026-10-15.md
	// 6.2). DeliveryDays are per (project root, day) COUNTS and ride the
	// DEFAULT metadata posture from every node; PullRequests (repo slug,
	// number, title, URL, hashed commit links) are composed ONLY under
	// shipsRawContent(), decided at the call site. Composed by
	// store.SelectDeliveryWireRows in deliverysummary.go, which reaches the
	// node-local delivery tables only through their owning loaders - this
	// file names none of them. Snapshot-recompute + server-upsert-idempotent;
	// no cursor effect.
	DeliveryDays []orgcontract.DeliveryDayRow
	PullRequests []orgcontract.PullRequestRow
	// UpdatePosture is the node's enum-only self-report of its own update
	// state (enterprise-update-management plan §2.1, ruling R10). nil until
	// cmd/observer wires the posture environment, so a node without the
	// feature pushes a byte-identical envelope.
	//
	// It is composed by store.SelectUpdatePosture in the sibling file
	// internal/store/updateposture.go, which owns the node-local read; this
	// file names those tables nowhere and the privacy sentinel forbids them
	// here by name. It IS counted by hasAggregates() — see hasPostures() for
	// why the original "a posture must never be the reason a push happens"
	// rule was the wrong trade (SF-19).
	UpdatePosture *orgcontract.UpdatePostureRow
	// Wave-3 per-developer enterprise wires — same shipsRawContent() gate
	// and one-owner Select-file discipline as the session wires above.
	AdvisorSuggestions []orgcontract.AdvisorSuggestionRow
	ProjectPatterns    []orgcontract.ProjectPatternRow
	BenchmarkRuns      []orgcontract.BenchmarkRunRow
	BenchmarkAttempts  []orgcontract.BenchmarkAttemptRow
	CompressionStats   []orgcontract.CompressionStatRow
	RoutingDevRows     []orgcontract.RoutingDevRow
	CodeintelDevRows   []orgcontract.CodeintelDevRow
	TerminalRuns       []orgcontract.TerminalRunRow
	TerminalCommands   []orgcontract.TerminalCommandRow
	RemoteAudit        []orgcontract.RemoteAuditRow
	GuardPins          []orgcontract.GuardPinRow
	GuardApprovals     []orgcontract.GuardApprovalRow
	// TerminalSummaries + RemoteAuditSummaries are the OPTIONAL Arc 4 P5h
	// terminal-detail aggregates, attached only under ShareOptions.TerminalDetail
	// and computed by store.SelectTerminalSummaries / SelectRemoteAuditSummaries
	// (which own the node-local terminal_* / remote_audit reads; this file names
	// none of those tables). Windowed-recompute + server-upsert-idempotent, so
	// they do not affect the per-table cursors.
	TerminalSummaries    []orgcontract.TerminalSummaryRow
	RemoteAuditSummaries []orgcontract.RemoteAuditSummaryRow
	// SandboxPosture + SandboxCapability are the OPTIONAL sandbox posture
	// aggregate (sandbox plan v2 section 8.4), composed by
	// composeSandboxPosture in sandboxposture.go under the terminal_detail
	// tier and only while the sandbox module binds its capability seam.
	SandboxPosture    []orgcontract.SandboxPostureRow
	SandboxCapability *orgcontract.SandboxCapabilityRow
	// SandboxEgressRefusals is the per-day egress refusal count by tier and
	// closed rule (audit CG-15, decision D-11), composed by
	// composeSandboxEgressCounts in sandboxegress_org.go ONLY on a managed
	// node (ShareOptions.Managed).
	SandboxEgressRefusals []orgcontract.SandboxEgressRefusalDayRow
	// SecurityPosture / SecurityFindings / AIChangeRecords are the OPTIONAL
	// security pillar wire (security plan 7.4), composed by composeSecurity
	// in secorgrows.go through the SecurityOrgProviders seam: only while the
	// security module is active and the share level allows, with raw fields
	// stripped unless shipsRawContent(). Snapshot-recompute + server-upsert
	// idempotent; no cursor effect.
	SecurityPosture  []orgcontract.SecurityPostureRow
	SecurityFindings []orgcontract.SecurityFindingRow
	AIChangeRecords  []orgcontract.AIChangeRecordRow
	// MCPRelayActivity is the OPTIONAL Agent Access P4 HMAC-only daily
	// aggregate of the node's MCP relay decisions (doc3 §9.5), composed by
	// store.SelectMCPRelayActivity in mcprelaysummary.go - which reads the
	// node-local relay chain through internal/mcprelay/record; this file
	// names no mcp_relay_* table (the privacy sentinel forbids it). Attached
	// under ShareOptions.MCPActivity on an INDIVIDUAL node, and by
	// shipsRawContent() posture on an enrolled teams/enterprise node
	// (R8.30.b / R9.5). Windowed-recompute + server-REPLACE-idempotent.
	MCPRelayActivity []orgcontract.MCPRelayActivityRow
	// MCPRelayEvents are the per-record relay events (decision / completion
	// / gap / gap_resolution, R14.5) - the L2 per-call wire of an enrolled
	// teams/enterprise node, attached ONLY under shipsRawContent(). A CURSOR
	// wire (PushCursor.MCPRelay) composed through the same seam and bounded
	// by fits(), so it is counted by RowCount like GuardEvents.
	MCPRelayEvents []orgcontract.MCPRelayEventRow
	// SessionLimitSnapshots is the per-session rate-limit window wire (lane
	// F-WIRE): the newest window observation per (session, provider) since
	// PushCursor.LimitSnapshots, metadata only (never the auth scope hash,
	// raw headers, status or counters). A CURSOR wire composed through the
	// internal/store/limitgauge.go seam (this file names no such table) and
	// bounded by the same fits() accounting, so it is counted by RowCount like
	// MCPRelayEvents. Attached under ShareOptions.LimitGauge or
	// shipsRawContent(); see the compose block for the gate.
	SessionLimitSnapshots []orgcontract.SessionLimitSnapshotRow
	// MCPInventory is the Agent Access P11 (c) configured-MCP-server
	// inventory, composed by store.SelectMCPInventory (mcpinventory.go)
	// through the host-bound MCPInventoryProviders seam - this file names no
	// inventory source. Attached under ShareOptions.MCPActivity on an
	// INDIVIDUAL node (REDUCED shape) and by shipsRawContent() posture on an
	// enrolled teams/enterprise node (FULL shape). Snapshot-recompute +
	// server-upsert-idempotent on (source_scope, locator_fingerprint).
	MCPInventory []orgcontract.MCPInventoryRow
	// RoutingDetails is the OPTIONAL Arc 4 P5d routing-detail aggregate,
	// attached only under ShareOptions.RoutingDetail and computed by
	// store.SelectRoutingDetail (which owns the node-local router_decisions
	// read; this file names no such table). Windowed-recompute +
	// server-upsert-idempotent, so it does not affect the per-table cursors.
	RoutingDetails []orgcontract.RoutingDetailRow
	// LimitGauges is the OPTIONAL Arc 4 P5e predictions aggregate, attached
	// only under ShareOptions.LimitGauge and computed by store.SelectLimitGauges
	// (which owns the node-local limit_snapshots read; this file names no such
	// table). Windowed-recompute + server-upsert-idempotent.
	LimitGauges []orgcontract.LimitGaugeRow
	// Obs* are the OPTIONAL org-tier observability rollups
	// (obs-org-tier plan), each attached only under its own ShareOptions
	// flag and composed via the obs provider seam (this file names no
	// obs_* table). All windowed-recompute + server-upsert-idempotent, so
	// none affects the per-table cursors.
	ObsSummaries  []orgcontract.ObsSummaryRow   // T1
	ObsTraces     []orgcontract.ObsTraceRow     // T2
	ObsSpans      []orgcontract.ObsSpanRow      // T2
	ObsSpanEvents []orgcontract.ObsSpanEventRow // T2
	ObsContent    []orgcontract.ObsContentRow   // T3
	ObsEvalRuns   []orgcontract.ObsEvalRow      // T4
	// ObsEndUserSpend is the T5 per-end-user spend aggregate (org-budget
	// guardrails plan §2.1), attached only under ObsSummary &&
	// shipsRawContent() (end-user PII). Aggregate — NOT counted by RowCount
	// (recomputes idempotently), but consulted by hasAggregates so an
	// aggregate-only batch still pushes.
	ObsEndUserSpend []orgcontract.ObsEndUserSpendRow // T5 (PII, gated)
	// ObsAdmissionEvents / ObsAdmissionPolicies are the OPTIONAL T6
	// input-admission tier (Plane-A admission org, gap-audit §2.1 / #1a),
	// attached only under ShareOptions.ObsAdmission and composed via the obs
	// provider seam (this file names no obs_* table). Events are counted by
	// RowCount (row-bearing, like the T2/T3 structure rows); Policies are
	// consulted by hasAggregates (windowed-recompute, server-upsert
	// idempotent) so a policies-only batch still pushes. Neither affects the
	// per-table cursors.
	ObsAdmissionEvents   []orgcontract.ObsAdmissionRow       // T6 events
	ObsAdmissionPolicies []orgcontract.ObsAdmissionPolicyRow // T6 policies
	// ObsEvalItems is the OPTIONAL T7 per-item eval tier (Plane-A eval-run
	// detail org, gap-audit §1 / §2.2 / §6), attached only under
	// ShareOptions.ObsEvalItems and composed via the obs provider seam (this
	// file names no obs_* table). Row-bearing (counted by RowCount, like the
	// T2/T3 structure rows + T6 events); windowed-recompute + server-upsert
	// idempotent, so it does not affect the per-table cursors.
	ObsEvalItems []orgcontract.ObsEvalItemRow // T7 per-item eval scores
	// ObsEgressDecisions is the OPTIONAL T8 egress-routing decision feed
	// (W5.3), attached only under ShareOptions.ObsEgress and composed via
	// the obs provider seam (this file names no obs_* table).
	ObsEgressDecisions []orgcontract.ObsEgressRow // T8 egress routing decisions
	// BudgetPosture is the node's enum-only self-report of whether the org's
	// BUDGET is holding here (org-budget plan §3.3d). nil until cmd/observer
	// wires the provider, so a node without the feature pushes a
	// byte-identical envelope.
	//
	// Composed by Store.composeBudgetPosture in the sibling file
	// internal/store/budgetposture.go through a func seam — there is no budget
	// table on the node, and this file names none. Like UpdatePosture it IS
	// counted by hasAggregates(), through hasPostures() — see there.
	BudgetPosture *orgcontract.BudgetPostureRow
	// ComponentPosture is the node's enum-only component posture (modular
	// packaging plan 6.4, T-682), composed by Store.composeComponentPosture in
	// componentposture.go through a func seam. nil until cmd/observer wires
	// the provider. It forces a push only when it changed since the last
	// delivered one (componentPostureChanged), so an idle node reports a
	// change once, not every interval.
	ComponentPosture *orgcontract.ComponentPostureRow
	// componentPostureChanged: ComponentPosture differs from the last one the
	// org server accepted from this process.
	componentPostureChanged bool
	// SettingsSnapshot is the per-machine settings snapshot (headless plan
	// O2): allow-listed plain-tier bools and closed enums only, composed by
	// Store.composeSettingsSnapshot in settingssnapshot.go through a func
	// seam. Attached only when it changed or is due for a resend, and an
	// attached one forces a push (hasPostures).
	SettingsSnapshot *orgcontract.SettingsSnapshotRow
	// AgentConfigState is a MANAGED node's applied state of the org's AI tool
	// settings policy (adapter config P7). Composed by
	// Store.composeAgentConfigState in agentconfigorg.go through a func seam
	// so this file names no node table; nil on an individual node, so the
	// envelope stays byte-identical there.
	AgentConfigState *orgcontract.AgentConfigStateReport
	// AgentConfigInventory is a MANAGED node's whole AI tool configuration
	// (D-112, T-427), composed by Store.composeAgentConfigInventory in
	// agentconfiginventory.go through a func seam; attached only under raw
	// content and only when it changed since the last accepted push.
	AgentConfigInventory *orgcontract.AgentConfigInventoryReport
	EstBytes             int64
	// agentConfigChanged: AgentConfigState differs from the last report this
	// process composed (hasPostures counts only a change).
	agentConfigChanged bool
	// Acks is what an ACCEPTED push acknowledges in the node-local re-send
	// queue (agent migration 140): the change-sequence snapshot every
	// cursor-wire row carried as NodeRev, the id range each cursor lane
	// shipped, and the rows the re-send lane shipped. orgclient hands it to
	// Store.AckPushedChanges after a 200 and nowhere else, so a failed push
	// leaves every queued change queued. Not a wire family (not a slice).
	Acks PushAcks
}

// RowCount is the total number of rows across all row-bearing tables in the
// batch (the aggregate rollups — routing/obs summaries — are not counted; they
// recompute idempotently and don't gate batch progress).
func (b PushBatch) RowCount() int {
	return len(b.Sessions) + len(b.Actions) + len(b.APITurns) + len(b.TokenUsage) +
		len(b.GuardEvents) + len(b.OTelContent) + len(b.MCPRelayEvents) +
		len(b.SessionLimitSnapshots) +
		len(b.ObsTraces) + len(b.ObsSpans) + len(b.ObsSpanEvents) + len(b.ObsContent) +
		len(b.ObsAdmissionEvents) + len(b.ObsEvalItems) + len(b.ObsEgressDecisions)
}

// hasAggregates reports whether the batch carries any windowed-recompute
// aggregate rollups that RowCount deliberately omits (they recompute
// idempotently and don't gate cursor progress): the routing summaries and the
// obs T1/T4 aggregates, and the envelope-level posture rows (hasPostures). A
// node opted into an aggregate-only tier (e.g. obs_summary with no trace rows),
// or one whose only news this tick is its own posture, has zero RowCount but
// must still push — so both are consulted here rather than being silently
// dropped by the PushOnce empty-batch early return.
func (b PushBatch) hasAggregates() bool {
	return len(b.RoutingSummaries) > 0 || len(b.CacheSummaries) > 0 ||
		len(b.CodeintelSummaries) > 0 || len(b.ProcessSummaries) > 0 ||
		len(b.SessionLOC) > 0 || len(b.LOCDays) > 0 ||
		len(b.AdvisorSuggestions) > 0 || len(b.ProjectPatterns) > 0 ||
		len(b.BenchmarkRuns) > 0 || len(b.BenchmarkAttempts) > 0 ||
		len(b.CompressionStats) > 0 ||
		len(b.RoutingDevRows) > 0 || len(b.CodeintelDevRows) > 0 ||
		len(b.TerminalRuns) > 0 || len(b.TerminalCommands) > 0 ||
		len(b.RemoteAudit) > 0 ||
		len(b.GuardPins) > 0 || len(b.GuardApprovals) > 0 ||
		len(b.TerminalSummaries) > 0 || len(b.RemoteAuditSummaries) > 0 ||
		len(b.RoutingDetails) > 0 || len(b.LimitGauges) > 0 ||
		b.hasModuleAggregates() ||
		len(b.ObsSummaries) > 0 ||
		len(b.ObsEvalRuns) > 0 || len(b.ObsEndUserSpend) > 0 ||
		len(b.ObsAdmissionPolicies) > 0 ||
		b.hasSessionAggregates() || b.hasPostures()
}

// hasModuleAggregates is the optional-module half of hasAggregates (the MCP
// relay activity and inventory, the sandbox posture), split out to keep
// hasAggregates under the complexity bar.
func (b PushBatch) hasModuleAggregates() bool {
	return len(b.MCPRelayActivity) > 0 || len(b.MCPInventory) > 0 || len(b.SandboxPosture) > 0 ||
		len(b.SandboxEgressRefusals) > 0 ||
		len(b.SecurityPosture) > 0 || len(b.SecurityFindings) > 0 || len(b.AIChangeRecords) > 0
}

// hasControl reports whether the batch carries control items (agent migration
// 141): tombstones or resync session manifests. They are neither rows nor
// aggregates, but a batch carrying only them must still push, or a node with
// nothing new would never deliver its deletions.
func (b PushBatch) hasControl() bool {
	return len(b.Deletions) > 0 || len(b.SessionManifests) > 0
}

// hasPostures reports whether the batch carries an envelope-level POSTURE row
// — the node's self-report of whether the org's budget is holding here
// (BudgetPosture) or of its own updater (UpdatePosture).
//
// WHY THEY COUNT (SF-19). Both fields shipped with the comment "a posture must
// never be the reason a push happens, or an idle node's egress would change the
// day this feature shipped". That trade was wrong, and the live estate proved
// it: a managed node whose intervention controller is running but which
// produced no new rows this tick pushes NOTHING, so the server never hears the
// posture at all and the Budgets page renders `direct_control =
// not_reported` — an absence — over a node that is in fact controlling
// processes. A posture that only ships alongside unrelated telemetry is a
// posture the admin cannot rely on, which is precisely the
// not-covered-vs-not-reported confusion these rows exist to remove.
//
// The egress this costs is one posture-sized envelope per push interval on a
// node that has opted into the rail at all (both fields are nil until their
// feature is wired), against a coverage cell that is otherwise structurally
// unable to tell "not enforcing" from "not reporting". Reporting rides the
// EXISTING push loop; there is deliberately no second loop.
func (b PushBatch) hasPostures() bool {
	return b.BudgetPosture != nil || b.UpdatePosture != nil || b.agentConfigChanged || b.AgentConfigInventory != nil || b.componentPostureChanged ||
		b.SettingsSnapshot != nil
}

// hasSessionAggregates is the SESSION-SCOPED half of hasAggregates, split
// mechanically to keep each function inside the gocyclo bound as wire families
// accumulate — the same split forcePusherOrgIDRest makes on the server side.
// The two halves are one predicate: a family belongs in exactly one of them,
// and hasAggregates ORs this in, so adding a row here has identical semantics
// to adding it there.
func (b PushBatch) hasSessionAggregates() bool {
	return len(b.SessionVerbositySummaries) > 0 || len(b.SessionCacheSummaries) > 0 ||
		len(b.SessionCacheEvents) > 0 ||
		len(b.SessionProcesses) > 0 || len(b.SessionNetworkEvents) > 0 ||
		len(b.SessionProcessRollups) > 0 || len(b.SessionProcessCaptureStats) > 0 ||
		len(b.SessionTaskItems) > 0 || len(b.SessionTaskTransitions) > 0 ||
		len(b.SessionToolAccounts) > 0 || len(b.SessionHookActivity) > 0 ||
		len(b.SessionQuality) > 0 ||
		len(b.CommitOwnership) > 0 ||
		len(b.DeliveryDays) > 0 || len(b.PullRequests) > 0
}

// Empty reports whether the batch carries nothing to push — no rows AND no
// aggregate rollups. An aggregate-only batch is NOT empty (see hasAggregates).
func (b PushBatch) Empty() bool {
	return b.RowCount() == 0 && !b.hasAggregates() && !b.hasControl()
}

// PushLogEntry is one row of org_push_log, surfaced to the dashboard.
type PushLogEntry struct {
	ID       int64
	PushedAt string
	RowCount int64
	Bytes    int64
	Status   string
	Error    string
}

// pushCursorFields maps every schema_meta cursor key to the PushCursor field
// it persists. Load, save and compare-and-swap all walk this ONE table, so a
// new cursor column cannot be read by one path and silently forgotten by
// another.
func pushCursorFields(c *PushCursor) map[string]*int64 {
	return map[string]*int64{
		pushCursorKeySessions:    &c.Sessions,
		pushCursorKeyActions:     &c.Actions,
		pushCursorKeyAPITurns:    &c.APITurns,
		pushCursorKeyTokenUsage:  &c.TokenUsage,
		pushCursorKeyGuardEvents: &c.GuardEvents,
		pushCursorKeyOTelContent: &c.OTelContent,
		pushCursorKeyMCPRelay:    &c.MCPRelay,
		// Per-session rate-limit windows (lane F-WIRE).
		pushCursorKeyLimitSnapshots: &c.LimitSnapshots,
	}
}

// LoadPushCursor reads the per-table push cursor from schema_meta. Missing
// keys (a never-pushed agent) read as 0.
func (s *Store) LoadPushCursor(ctx context.Context) (PushCursor, error) {
	var c PushCursor
	for key, dst := range pushCursorFields(&c) {
		v, err := s.readMeta(ctx, key)
		if err != nil {
			return PushCursor{}, fmt.Errorf("store.LoadPushCursor: %w", err)
		}
		if v != "" {
			n, perr := strconv.ParseInt(v, 10, 64)
			if perr != nil {
				return PushCursor{}, fmt.Errorf("store.LoadPushCursor: parse %s=%q: %w", key, v, perr)
			}
			*dst = n
		}
	}
	return c, nil
}

// readPushCursorTx reads the persisted cursor inside tx. Missing keys read as
// 0, exactly like LoadPushCursor.
func readPushCursorTx(ctx context.Context, tx *sql.Tx) (PushCursor, error) {
	var c PushCursor
	for key, dst := range pushCursorFields(&c) {
		var v string
		err := tx.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key = ?`, key).Scan(&v)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return PushCursor{}, fmt.Errorf("read %s: %w", key, err)
		}
		if v == "" {
			continue
		}
		n, perr := strconv.ParseInt(v, 10, 64)
		if perr != nil {
			return PushCursor{}, fmt.Errorf("parse %s=%q: %w", key, v, perr)
		}
		*dst = n
	}
	return c, nil
}

// writePushCursorTx upserts every cursor key inside tx.
func writePushCursorTx(ctx context.Context, tx *sql.Tx, c PushCursor) error {
	for key, val := range pushCursorFields(&c) {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_meta(key, value) VALUES(?, ?)
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			key, strconv.FormatInt(*val, 10)); err != nil {
			return fmt.Errorf("set %s: %w", key, err)
		}
	}
	return nil
}

// SavePushCursor persists the per-table push cursor to schema_meta in one tx,
// unconditionally. This is the CURSOR-MOVER path: enrolment seeding it at the
// live high-water mark and `observer org backfill` resetting it are both
// deliberate operator acts that must win. The push loop must NOT use it — see
// SavePushCursorIfUnchanged.
func (s *Store) SavePushCursor(ctx context.Context, c PushCursor) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store.SavePushCursor: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := writePushCursorTx(ctx, tx, c); err != nil {
		return fmt.Errorf("store.SavePushCursor: %w", err)
	}
	// A cursor MOVER also moves the re-send floor with it (agent migration
	// 140): enrolment's seed is exactly the line below which rows were
	// deliberately never shared, and a backfill reset to 0 deliberately
	// shares everything. Same transaction, so the triggers never see a
	// cursor without its floor.
	if err := resetPushTrackingTx(ctx, tx, c); err != nil {
		return fmt.Errorf("store.SavePushCursor: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store.SavePushCursor: commit: %w", err)
	}
	return nil
}

// SavePushCursorIfUnchanged writes next only if the stored cursor still equals
// expected, re-reading and writing inside ONE transaction. The agent DSN opens
// every transaction with BEGIN IMMEDIATE (internal/db.Open's `_txlock=immediate`),
// so the re-read and the write are atomic against any other writer — including
// a separate `observer` process. It reports whether the write happened.
//
// This is the guard for the push loop's read-then-write cycle. Two legitimate
// movers use the plain SavePushCursor and own the stored value: enrolment,
// which seeds it at the current high-water mark, and
// `observer org backfill --all --confirm`, which deliberately resets it to
// zero. A push cycle that loaded the cursor BEFORE either landed must not save
// its own now-stale value afterwards — writing it back DOWN replays the whole
// pre-enrolment history (the 2026-09-07 re-enrolment regression), and writing
// it back UP silently undoes an operator's backfill reset. The CAS covers both
// directions because it compares for equality, not ordering.
//
// A false return is not an error: the rows the cycle already delivered are
// absorbed by the server's INSERT OR IGNORE dedup, so the caller simply keeps
// the stored cursor and drops its own.
func (s *Store) SavePushCursorIfUnchanged(ctx context.Context, expected, next PushCursor) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store.SavePushCursorIfUnchanged: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	stored, err := readPushCursorTx(ctx, tx)
	if err != nil {
		return false, fmt.Errorf("store.SavePushCursorIfUnchanged: %w", err)
	}
	if stored != expected {
		return false, nil
	}
	if err := writePushCursorTx(ctx, tx, next); err != nil {
		return false, fmt.Errorf("store.SavePushCursorIfUnchanged: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("store.SavePushCursorIfUnchanged: commit: %w", err)
	}
	return true, nil
}

// PushEligibleCounts returns, for the five cursor tables a status report
// shows (sessions, actions, api_turns, token_usage, guard_events), how many
// rows sit ABOVE cur: exactly the rows the next push would read for that
// table, before scope and budget. On an enrolled node only the rows the
// enrolled org may receive are counted (agent migration 250, D-43): a row
// whose session belongs to another org, or to no org, is never sent to it,
// so `observer org backfill` and the switch drain count what really ships.
//
// IT IS A ROW COUNT, NOT MAX-ID MINUS CURSOR (T-373). Ids have gaps (a
// deleted or retention-pruned row leaves one), and sessions has no INTEGER
// PRIMARY KEY, so its implicit rowid can fall BELOW the cursor when the
// newest rows are deleted (the orphaned-session sweep at daemon start). The
// subtraction then over-stated the count or went negative. A count over the rowid range is an index seek bounded by what
// is actually waiting. Pass the zero cursor for every row in each table.
func (s *Store) PushEligibleCounts(ctx context.Context, cur PushCursor) (PushCursor, error) {
	dest, err := s.orgDestinationFor(ctx, "")
	if err != nil {
		return PushCursor{}, fmt.Errorf("store.PushEligibleCounts: %w", err)
	}
	// sessionPred / rowPred narrow each count to the destination org; both
	// are empty on a node that is not enrolled.
	sessionPred, rowPred := "", ""
	if !dest.open {
		sessionPred = ` AND COALESCE(authority_org_key, '') = ?`
		rowPred = attributedCountPredicate
	}
	var c PushCursor
	for _, q := range []struct {
		sql   string
		after int64
		dst   *int64
	}{
		{`SELECT COUNT(*) FROM sessions WHERE rowid > ?` + sessionPred, cur.Sessions, &c.Sessions},
		{`SELECT COUNT(*) FROM actions t WHERE t.id > ?` + rowPred, cur.Actions, &c.Actions},
		{`SELECT COUNT(*) FROM api_turns t WHERE t.id > ? AND ` + apiTurnPlaneBOnly + rowPred, cur.APITurns, &c.APITurns},
		{`SELECT COUNT(*) FROM token_usage t WHERE t.id > ?` + rowPred, cur.TokenUsage, &c.TokenUsage},
		{`SELECT COUNT(*) FROM guard_events t WHERE t.id > ?` + rowPred, cur.GuardEvents, &c.GuardEvents},
	} {
		args := []any{q.after}
		if !dest.open {
			args = append(args, dest.key)
		}
		if err := s.db.QueryRowContext(ctx, q.sql, args...).Scan(q.dst); err != nil {
			return PushCursor{}, fmt.Errorf("store.PushEligibleCounts: %w", err)
		}
	}
	return c, nil
}

// clampSessionPushCursor lowers the sessions push cursor to the table's
// current MAX(rowid) when it is above it (T-373).
//
// sessions keys the push by its IMPLICIT rowid, and SQLite assigns a new
// implicit rowid as MAX(rowid)+1. When the newest sessions are deleted
// (the orphaned-session sweep removes sessions that never produced a row),
// MAX(rowid) drops below the cursor and every new session is then allocated
// a rowid AT OR BELOW it, so `rowid > cursor` never selects it: new sessions
// stopped shipping until the table grew past the old high-water mark.
// Lowering the cursor to the current maximum cannot re-ship anything (no row
// exists between the two) and lets the next new session through. The other
// cursor tables use AUTOINCREMENT ids, which are never reused, so they need
// no clamp.
//
// VACUUM DOES NOT RENUMBER sessions (T-423, grounded 2026-10-05). SQLite
// only "may" change implicit rowids on VACUUM; in practice VACUUM and VACUUM
// INTO keep them for any table with an index, and sessions always has its
// TEXT PRIMARY KEY autoindex. Every product VACUUM path (archive reclaim,
// db vacuum / backup, the auto_vacuum conversion, the update snapshot) is
// pinned by orgpush_vacuum_test.go, and a manual VACUUM from the system
// sqlite3 CLI (3.31.1) behaves the same. A hand-made dump/reload of the database file WOULD renumber sessions and is
// not covered by this clamp; it is not a product path.
func (s *Store) clampSessionPushCursor(ctx context.Context, cursor int64) (int64, error) {
	var maxRowid int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(rowid), 0) FROM sessions`).Scan(&maxRowid); err != nil {
		return cursor, fmt.Errorf("store.clampSessionPushCursor: %w", err)
	}
	if cursor > maxRowid {
		return maxRowid, nil
	}
	return cursor, nil
}

// SessionPushCursorClamper is the one method ClampSessionPushCursor needs:
// both *sql.DB and *sql.Tx satisfy it, so a deleter clamps inside its own
// delete transaction.
type SessionPushCursorClamper interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// ClampSessionPushCursor lowers the PERSISTED sessions push cursor and the
// sessions re-send floor (migration 140) to the table's current
// MAX(rowid), when they are above it (T-373). Every node-side deleter of
// sessions calls it right after its delete, before any new session can be
// inserted: that is the only moment the lowering is provably exact, since
// the next implicit rowid SQLite hands out is MAX(rowid)+1 and would
// otherwise land at or below the cursor and never ship (and, below the
// floor, never be re-sent). No row exists between the new and the old value,
// so nothing is re-shipped. A node that is not enrolled has neither key and
// the statements change nothing.
func ClampSessionPushCursor(ctx context.Context, ex SessionPushCursorClamper) error {
	for _, key := range []string{pushCursorKeySessions, "org_push_floor_sessions"} {
		if _, err := ex.ExecContext(ctx, `
			UPDATE schema_meta
			   SET value = CAST((SELECT COALESCE(MAX(rowid), 0) FROM sessions) AS TEXT)
			 WHERE key = ?
			   AND CAST(value AS INTEGER) > (SELECT COALESCE(MAX(rowid), 0) FROM sessions)`, key); err != nil {
			return fmt.Errorf("store.ClampSessionPushCursor: %s: %w", key, err)
		}
	}
	return nil
}

// CurrentMaxIDs returns the current high-water id of each table. Enrolment
// seeds the push cursor from this so only activity *after* enrolment is
// shared — the agent never retroactively pushes a developer's pre-enrolment
// history.
func (s *Store) CurrentMaxIDs(ctx context.Context) (PushCursor, error) {
	var c PushCursor
	for q, dst := range map[string]*int64{
		`SELECT COALESCE(MAX(rowid), 0) FROM sessions`:  &c.Sessions,
		`SELECT COALESCE(MAX(id), 0) FROM actions`:      &c.Actions,
		`SELECT COALESCE(MAX(id), 0) FROM api_turns`:    &c.APITurns,
		`SELECT COALESCE(MAX(id), 0) FROM token_usage`:  &c.TokenUsage,
		`SELECT COALESCE(MAX(id), 0) FROM guard_events`: &c.GuardEvents,
		`SELECT COALESCE(MAX(id), 0) FROM otel_content`: &c.OTelContent,
	} {
		if err := s.db.QueryRowContext(ctx, q).Scan(dst); err != nil {
			return PushCursor{}, fmt.Errorf("store.CurrentMaxIDs: %w", err)
		}
	}
	// The relay chain's high-water mark comes through its one-owner seam
	// (mcprelaysummary.go) rather than a table name here - the privacy
	// sentinel forbids the relay tables in this file.
	seq, err := s.mcpRelayHeadSeq(ctx)
	if err != nil {
		return PushCursor{}, fmt.Errorf("store.CurrentMaxIDs: %w", err)
	}
	c.MCPRelay = seq
	// Same for the rate-limit snapshot log: limitgauge.go owns that read.
	lim, err := s.limitSnapshotHeadID(ctx)
	if err != nil {
		return PushCursor{}, fmt.Errorf("store.CurrentMaxIDs: %w", err)
	}
	c.LimitSnapshots = lim
	return c, nil
}

// RecordPush appends a row to org_push_log. status is 'ok' | 'retry' | 'failed'.
func (s *Store) RecordPush(ctx context.Context, rowCount, byteCount int64, status, errMsg string) error {
	var errVal any
	if errMsg != "" {
		errVal = errMsg
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO org_push_log(pushed_at, row_count, byte_count, status, error)
		 VALUES (datetime('now'), ?, ?, ?, ?)`,
		rowCount, byteCount, status, errVal)
	if err != nil {
		return fmt.Errorf("store.RecordPush: %w", err)
	}
	return nil
}

// SaveLastPushPayload records the JSON of the most recent successfully-pushed
// envelope (the content-free rollup) so the dashboard can show what was shared.
func (s *Store) SaveLastPushPayload(ctx context.Context, payload []byte) error {
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO schema_meta(key, value) VALUES(?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		lastPushPayloadKey, string(payload)); err != nil {
		return fmt.Errorf("store.SaveLastPushPayload: %w", err)
	}
	return nil
}

// LoadLastPushPayload returns the JSON of the last pushed envelope, or nil when
// the agent has never pushed (or has unenrolled).
func (s *Store) LoadLastPushPayload(ctx context.Context) ([]byte, error) {
	v, err := s.readMeta(ctx, lastPushPayloadKey)
	if err != nil {
		return nil, fmt.Errorf("store.LoadLastPushPayload: %w", err)
	}
	if v == "" {
		return nil, nil
	}
	return []byte(v), nil
}

// SaveOrgPolicyETag records the ETag of the most recently verified policy
// bundle (guard spec §14.2). Overwritten on every applied fetch.
func (s *Store) SaveOrgPolicyETag(ctx context.Context, etag string) error {
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO schema_meta(key, value) VALUES(?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		orgPolicyETagKey, etag); err != nil {
		return fmt.Errorf("store.SaveOrgPolicyETag: %w", err)
	}
	return nil
}

// LoadOrgPolicyETag returns the last verified bundle's ETag, or "" when the
// agent has never applied a bundle.
func (s *Store) LoadOrgPolicyETag(ctx context.Context) (string, error) {
	v, err := s.readMeta(ctx, orgPolicyETagKey)
	if err != nil {
		return "", fmt.Errorf("store.LoadOrgPolicyETag: %w", err)
	}
	return v, nil
}

// PushBreakerState is an OPEN oversized-batch circuit: the push loop is parked
// until Until because the composed envelope could not satisfy the accepted body
// limit. Reason is the underlying ErrBatchTooLarge message (serialized vs limit
// bytes) — operator-facing diagnostics, never row content.
type PushBreakerState struct {
	Reason string
	Until  time.Time
}

// OpenPushBreaker records that the push loop is parked until `until` because of
// an oversized batch. Overwrites any previous record (each park restarts the
// clock), so the surface always shows the CURRENT pause, not the first one.
func (s *Store) OpenPushBreaker(ctx context.Context, until time.Time, reason string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store.OpenPushBreaker: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for key, val := range map[string]string{
		pushBreakerUntilKey:  until.UTC().Format(time.RFC3339),
		pushBreakerReasonKey: reason,
	} {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_meta(key, value) VALUES(?, ?)
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, val); err != nil {
			return fmt.Errorf("store.OpenPushBreaker: set %s: %w", key, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store.OpenPushBreaker: commit: %w", err)
	}
	return nil
}

// ClearPushBreaker closes the circuit. Idempotent — a no-op when no record
// exists, so the push loop can call it unconditionally after a successful cycle.
func (s *Store) ClearPushBreaker(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM schema_meta WHERE key IN (?, ?)`,
		pushBreakerUntilKey, pushBreakerReasonKey); err != nil {
		return fmt.Errorf("store.ClearPushBreaker: %w", err)
	}
	return nil
}

// LoadPushBreaker returns the OPEN circuit, or (nil, nil) when pushes are not
// parked. An elapsed Until reads as nil: the park is over and the next cycle
// retries, so reporting it as still-open would be dishonest. A re-failing push
// immediately re-opens the record, so a genuinely stuck node stays lit.
func (s *Store) LoadPushBreaker(ctx context.Context) (*PushBreakerState, error) {
	raw, err := s.readMeta(ctx, pushBreakerUntilKey)
	if err != nil {
		return nil, fmt.Errorf("store.LoadPushBreaker: %w", err)
	}
	if raw == "" {
		return nil, nil
	}
	until, perr := time.Parse(time.RFC3339, raw)
	if perr != nil {
		return nil, fmt.Errorf("store.LoadPushBreaker: parse %s=%q: %w", pushBreakerUntilKey, raw, perr)
	}
	if !until.After(time.Now().UTC()) {
		return nil, nil
	}
	reason, err := s.readMeta(ctx, pushBreakerReasonKey)
	if err != nil {
		return nil, fmt.Errorf("store.LoadPushBreaker: %w", err)
	}
	return &PushBreakerState{Reason: reason, Until: until}, nil
}

// LastPushLog returns the most recent org_push_log row, or (nil, nil) when the
// agent has never pushed.
func (s *Store) LastPushLog(ctx context.Context) (*PushLogEntry, error) {
	var e PushLogEntry
	var errVal sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT id, pushed_at, row_count, byte_count, status, error
		   FROM org_push_log ORDER BY id DESC LIMIT 1`).
		Scan(&e.ID, &e.PushedAt, &e.RowCount, &e.Bytes, &e.Status, &errVal)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store.LastPushLog: %w", err)
	}
	e.Error = errVal.String
	return &e, nil
}

// ClearLastPushState removes the prior-run last-push payload + log so
// `observer org status` after a re-enroll shows "(none yet)" instead of
// a stale timestamp. Called by orgclient.Enroll alongside the cursor
// seed; idempotent on a never-pushed agent. N5 in
// docs/audits/teams-test-regression-2026-06-03.md.
func (s *Store) ClearLastPushState(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store.ClearLastPushState: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM schema_meta WHERE key = ?`, lastPushPayloadKey); err != nil {
		return fmt.Errorf("store.ClearLastPushState: clear payload: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM org_push_log`); err != nil {
		return fmt.Errorf("store.ClearLastPushState: clear log: %w", err)
	}
	// A re-enrol starts a fresh push history, so a pause carried over from the
	// previous enrolment would be stale copy on the dashboard.
	if _, err := tx.ExecContext(ctx, `DELETE FROM schema_meta WHERE key IN (?, ?)`,
		pushBreakerUntilKey, pushBreakerReasonKey); err != nil {
		return fmt.Errorf("store.ClearLastPushState: clear push breaker: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store.ClearLastPushState: commit: %w", err)
	}
	return nil
}

// ScopeOptions restricts which projects feed the push by exact
// project_root path. Empty Allowlist + empty Denylist (the zero value)
// means "every project ships" — preserving v1.7.x behaviour. When
// Allowlist is non-empty, only listed roots are eligible; Denylist
// then strips anything matching from the result.
//
// Implementation note: SelectUnpushedSince resolves the list of project
// IDs once at the start of the query and inlines them into the SQL
// filters. modernc/sqlite has no native array-IN binding, so we render
// the IN-list inline (safe because every value came from a config-file
// allow/denylist, not user input).
type ScopeOptions struct {
	ProjectRootAllowlist []string
	ProjectRootDenylist  []string
	// GuardEventsUnscoped exempts guard_events from the two lists: the
	// organization governs this node's scope (a managed enrolment), so a
	// verdict the org's policy enforced reaches the org whatever project
	// the node narrowed itself to (control-coverage audit CG-13). Zero
	// value: the lists narrow guard events like every other table, except
	// session-less verdicts, which always ship (guardEventScope).
	GuardEventsUnscoped bool
	// Settle is the token_usage settle holdback (pushsettle.go): which
	// rows are not yet ELIGIBLE this tick because their generation timing
	// may still be stamped. Zero value = no holdback.
	Settle PushSettle
}

// guardEventScope is the guard_events lane's scope rule (CG-13), as the SQL
// clause appended to its query and whether a session-less row it ships must
// drop its content-bearing fields. Rows, top-down:
//
//	no local scope, or the org governs it  -> every row, content per share
//	scope matched no project               -> session-less rows only, stripped
//	scope matched projects                 -> in-scope rows, plus session-less rows stripped
//
// filter is resolveScopeFilter's project-id list (formatted int64s).
func guardEventScope(scope ScopeOptions, filter string, noMatch bool) (clause string, stripSessionless bool) {
	switch {
	case scope.GuardEventsUnscoped || !scope.IsScoped():
		return "", false
	case noMatch || filter == "":
		return ` AND COALESCE(ge.session_id,'') = ''`, true
	default:
		return ` AND (COALESCE(ge.session_id,'') = '' OR s.project_id IN (` + filter + `))`, true //nolint:gosec // G202: filter is the resolved integer project-id list
	}
}

// IsScoped reports whether either list is non-empty (the query path
// must compute project IDs).
func (s ScopeOptions) IsScoped() bool {
	return len(s.ProjectRootAllowlist) > 0 || len(s.ProjectRootDenylist) > 0
}

// ShareOptions controls which content-bearing columns the org-push seam
// includes in the wire payload.
//
// The default zero value (FullContent=false, no TargetActionAllowlist) is
// the v1.8.0 metadata-only posture: only sha256-hex hashes ship for the
// content-bearing columns (target/source_file/project_root/git_remote),
// with the raw values withheld. The node operator can opt the local
// daemon into full-content sharing by setting
// [org_client.share].full_content = true in their TOML config; the org
// admin cannot force this on remotely.
//
// TargetActionAllowlist, when non-empty, restricts which action types may
// carry a raw `target` even when FullContent is false. Use this to ship
// human-readable file paths for safe action types (read_file, edit_file,
// write_file) while withholding shell command bodies (run_command) and
// assistant prose (task_complete). Empty list means: no exceptions —
// when FullContent is false, NO action ships a raw target.
type ShareOptions struct {
	FullContent           bool
	TargetActionAllowlist []string
	// AdminManaged flips the content-sharing DEFAULT for an admin-driven
	// (native-console) deployment. In that model the org admin provisions the
	// node via managed-settings/MDM and configures the telemetry collection at
	// the source, so the node-opt-in premise is inverted: all content-bearing
	// columns ship raw by default. It is still a NODE-SIDE config the admin
	// authors through the node's provisioning — there is no server-side force
	// override (the no-remote-force invariant holds). Default false, so the
	// zero value remains the metadata-only posture and the privacy invariant
	// test is unchanged. shipsRawContent() is the single place this OR's with
	// FullContent.
	AdminManaged bool
	// EnterpriseGranted flips shipsRawContent() on under the Plane B
	// dual-mode gateway / RBAC-IA design's enterprise grant (2026-08-29,
	// §5.3 scope item 4): govern.Effective.GrantsEnterpriseContent() — a
	// managed node whose enrolment grant honors the extract.managed umbrella
	// AND all three highest-sensitivity extraction tokens (extract.codeintel,
	// extract.process, extract.terminal). It is a THIRD, independent way to
	// authorize raw content, alongside the node-local opt-in (FullContent)
	// and the admin-driven provisioning default-flip (AdminManaged) — set at
	// the ONE ShareOptions construction site (internal/orgclient), never
	// here, exactly like FullToolBodies/CacheDetail/etc.'s own managed-raise
	// wiring. Default false, so the zero value remains the metadata-only
	// posture and the privacy invariant test is unchanged. The invariant
	// this field exists to uphold: raw content ships ONLY under local
	// opt-in (FullContent) OR the enterprise grant (EnterpriseGranted) —
	// never server-forced outside of one of those two node-consulted paths
	// (AdminManaged is itself a node-authored config, per the package-level
	// "never server-forced" doc already governing AdminManaged above).
	EnterpriseGranted bool
	// RoutingSummary opts the §R19.4 aggregate rollup onto the wire
	// (counts + dollars by tier/reason only — see
	// store.SelectRoutingSummaries, which owns the aggregation; this
	// file never names the underlying node-local tables). Its own
	// consent toggle (model-routing spec §R26.4), default false.
	RoutingSummary bool
	// ObsSummary / ObsTraces / ObsContent / ObsEvalSummary are the
	// org-tier observability opt-ins (obs-org-tier plan §1, the T1–T4
	// ladder). Each default false, each independent, none server-forced.
	// The underlying obs_* reads are owned by internal/obs and reached
	// ONLY through the injected obs provider seam (Store.SetObsOrgProviders)
	// — this file composes them via a function call and names no obs_*
	// table, so the privacy sentinel stays green (like RoutingSummary).
	// ObsContent additionally requires shipsRawContent() for raw bodies
	// (content_hash ships regardless).
	ObsSummary     bool // T1 aggregate
	ObsTraces      bool // T2 structure
	ObsContent     bool // T3 content bodies
	ObsEvalSummary bool // T4 eval health
	// ObsAdmission is the T6 input-admission opt-in (Plane-A admission org
	// tier, gap-audit §2.1 / #1a). Default false, node-side only, never
	// server-forced — same posture as the other obs_* opt-ins. Verdict events
	// + policy snapshots are composed via the obs provider seam; the verdict
	// PII/prose columns additionally require shipsRawContent() (policy Body
	// ships regardless).
	ObsAdmission bool // T6 input-admission
	// ObsEvalItems is the T7 per-item eval opt-in (Plane-A eval-run detail org
	// tier, gap-audit §1 / §2.2 / §6). Default false, node-side only, never
	// server-forced — same posture as the other obs_* opt-ins. Per-item scores
	// are composed via the obs provider seam; the item content excerpts
	// additionally require shipsRawContent() (score metadata + content_hash ship
	// regardless).
	ObsEvalItems bool // T7 per-item eval scores
	// ObsEgress gates the T8 egress-routing decision feed (W5.3). Default
	// false, node-side only, never server-forced. Tenant/User columns
	// additionally require shipsRawContent().
	ObsEgress bool // T8 egress routing decisions
	// FullToolBodies ships the four `actions` body columns (raw_tool_input,
	// raw_tool_output, preceding_reasoning, error_message) that the local
	// dashboard renders inline and that this seam NEVER ships in any other
	// mode. It is a DISTINCT tier from shipsRawContent() (which ships
	// paths/targets, never these bodies), so extraction is granular per the
	// enterprise-managed control model. Default false; on an individual node
	// it is node-opt-in only, on a managed node the org may RAISE it
	// (extract.managed) — the merge that can raise it lives at the ONE
	// ShareOptions construction site (internal/orgclient), never here.
	FullToolBodies bool
	// CacheDetail ships the Arc 4 P5c cache-detail aggregate (day × model ×
	// kind counts + tokens + cost delta) computed by store.SelectCacheSummaries
	// — which owns the node-local cache_events read; this file never names the
	// cache_* tables (the privacy sentinel forbids them here). Default false; on
	// an individual node node-opt-in only, on a managed node org-raisable
	// (extract.managed). The cache_* tables stay node-local except for this
	// content-free aggregate under this explicit tier.
	CacheDetail bool
	// RoutingDetail ships the Arc 4 P5d routing-detail aggregate (day ×
	// original_model × selected_model × turn_kind × mode counts + savings)
	// computed by store.SelectRoutingDetail — which owns the node-local
	// router_decisions read; this file never names that table. Distinct from
	// RoutingSummary (model-id-free tier aggregate); this tier discloses the
	// actual model ids. Default false; node-opt-in individual, org-raisable
	// (extract.managed) managed.
	RoutingDetail bool
	// LimitGauge ships the Arc 4 P5e predictions aggregate (per day × provider
	// rate-limit utilization) computed by store.SelectLimitGauges — which owns
	// the node-local limit_snapshots read; this file never names that table.
	// Content-free (utilization stats only). Default false; node-opt-in
	// individual, org-raisable (extract.managed) managed. It also gates the
	// per-session sibling PushBatch.SessionLimitSnapshots (lane F-WIRE), which
	// additionally ships under shipsRawContent().
	LimitGauge bool
	// CodeintelDetail ships the Arc 4 P5f codeintel-detail aggregate (per
	// project-hash × language file/symbol/edge counts) computed by
	// store.SelectCodeintelSummaries — which owns the node-local codeintel_*
	// read; this file never names those tables (the privacy sentinel forbids
	// them here). Content-free STRUCTURE counts only — no symbol name, fqn,
	// signature, or raw path. Default false; on an individual node
	// node-opt-in only, on a managed node org-raisable via the DISTINCT
	// extract.codeintel authority (NOT the umbrella extract.managed — this is
	// the highest-sensitivity tier and gets its own explicit consent).
	CodeintelDetail bool
	// ProcessDetail ships the Arc 4 P5g process-detail aggregate (per day ×
	// tool run/exit/duration counts) computed by store.SelectProcessSummaries
	// — which owns the node-local process_runs read; this file never names the
	// process_* tables (the privacy sentinel forbids them here). Content-free
	// counts only — no exe path, argv, cwd, network body, or hash. Default
	// false; on an individual node node-opt-in only, on a managed node
	// org-raisable via the DISTINCT extract.process authority (NOT the umbrella
	// extract.managed — the process/eBPF trees are a highest-sensitivity tier).
	ProcessDetail bool
	// TerminalDetail ships the Arc 4 P5h terminal-detail aggregates (per
	// day×tool×kind terminal run/command counts + per day×kind×decision×principal
	// remote-audit event counts) computed by store.SelectTerminalSummaries /
	// SelectRemoteAuditSummaries — which own the node-local terminal_* /
	// remote_audit reads; this file never names those tables (the privacy
	// sentinel forbids them here, and they carry dedicated never-ships tests).
	// Content-free counts only — no command, hash, session id, peer address, or
	// route. Default false; on an individual node node-opt-in only, on a managed
	// node org-raisable via the DISTINCT extract.terminal authority. Shipping
	// this aggregate is the deliberate, reviewed reversal of the raw tables'
	// never-ships pin.
	TerminalDetail bool
	// TaskDetail ships the session task/todo checklist (W2 of
	// docs/plans/node-session-detail-trickle-up-to-org-plan-2026-09-10.md),
	// composed by store.SelectSessionTaskItems / SelectSessionTaskTransitions
	// — which own the node-local read; this file never names the task_*
	// tables (the privacy sentinel forbids them here). It is a TWO-LEVEL
	// tier: this flag alone ships the status vocabulary, the vendor
	// raw_status spelling, the counters and the transitions; the item PROSE
	// (Content / ActiveForm / Owner) additionally requires shipsRawContent(),
	// decided at the ONE composition site by passing the predicate into the
	// Select. Default false; node-opt-in on an individual node, org-raisable
	// on a managed node via the DISTINCT extract.tasks authority. Shipping
	// these rows at all is the deliberate, reviewed reversal of migration
	// 109's node-local pin.
	TaskDetail bool
	// ToolAccountDetail ships the vendor login / account observations (W3 of
	// the same plan), composed by store.SelectSessionToolAccounts — which
	// owns the node-local read; this file never names the observation table.
	// Also a TWO-LEVEL tier: this flag alone ships
	// the binding enums plus the opaque account_key and observation time; the
	// raw identity (Email / Name / AccountID — developer PII) additionally
	// requires shipsRawContent() (operator decision D2). Default false;
	// node-opt-in individual, org-raisable managed via the DISTINCT
	// extract.tool_accounts authority. Reverses migration 111's node-local
	// pin under this explicit tier.
	ToolAccountDetail bool
	// HookActivity ships the per-session hook liveness counts (surface-gap
	// review OBS-7, decision DEC-5), composed by
	// store.SelectSessionHookActivity, which owns the node-local read. A
	// metadata tier: this flag alone ships counts, times and the coarse env
	// classes; a content-level class (the CLAUDE_CONFIG_DIR hash)
	// additionally requires shipsRawContent(). Default false; node-opt-in
	// individual, org-raisable managed via extract.hook_activity or the
	// umbrella.
	HookActivity bool
	// MCPActivity opts an INDIVIDUAL (non-org-enrolled) node's HMAC-only
	// daily MCP relay aggregate (MCPRelayActivityRow) onto the wire - Agent
	// Access ruling R8.30.b, [org_client.share].mcp_activity, default false.
	// It applies ONLY to an individual node: an enrolled teams/enterprise
	// node ships the aggregate AND the per-record L2 events by capture
	// posture (shipsRawContent(), R9.5 / R11.10 - the raise on an already-
	// enrolled node is the SIGNED governance grant, EnterpriseGranted, never
	// a config rewrite), and this flag neither adds nor removes anything
	// there. Deliberately NOT an org-raisable share tier (absent from the
	// node-governance share vocabulary): there is nothing for an org to
	// raise on a node it does not manage. Composed by
	// store.SelectMCPRelayActivity, which owns the read; this file never
	// names the relay tables.
	MCPActivity bool
	// Managed is true when this node enrolled under Enterprise-Managed
	// Tenancy: govern.Effective.Managed, the single predicate every
	// managed-only authority is gated on, copied in by the ONE construction
	// site that reads the live governance (cmd/observer lowerShareOptions),
	// never from the node's config. It gates the managed-only wires: today
	// the sandbox egress refusal counts (audit CG-15, decision D-11). Not a
	// content tier and not a share key: it does not touch shipsRawContent(),
	// and the zero value (individual or unenrolled node) ships none of them.
	Managed bool
	// Security is [org_client.share].security, the INDIVIDUAL node's security
	// share level (security plan 7.4, Q7: default off, never remote). It is
	// read only by the SecurityOrgProviders Level func the cmd layer binds,
	// which on a MANAGED node follows the in-force pull instead.
	Security string
}

// shipsRawContent reports whether raw content-bearing columns ship under these
// options: true when the node opted into full content (FullContent), OR when
// the node is in admin-managed mode (AdminManaged, the native-console
// default-flip), OR when the node's managed enrolment grant carries the
// enterprise-content grant (EnterpriseGranted,
// govern.Effective.GrantsEnterpriseContent() — the Plane B dual-mode gateway
// / RBAC-IA design, 2026-08-29 §5.3). This is the ONE predicate every
// content-strip site consults so the three knobs can never diverge. Raw
// content ships ONLY under one of these three node-consulted paths — never
// server-forced outside of them.
func (o ShareOptions) shipsRawContent() bool {
	return o.FullContent || o.AdminManaged || o.EnterpriseGranted
}

// ShipsRawContent exposes [ShareOptions.shipsRawContent] — verbatim, by
// delegation, never by re-deriving the disjunction — to callers OUTSIDE this
// package that must make the same decision the wire seam makes. Today that is
// the adapter-side message-content producer's gate
// (internal/store/messagecontent.go, wired in
// cmd/observer/content_capture_wire.go). Delegating is what keeps the local
// capture decision and the wire decision from ever disagreeing: there is still
// exactly ONE predicate, and tests/invariant's source-level pin on that
// predicate's body stays meaningful.
func (o ShareOptions) ShipsRawContent() bool {
	return o.shipsRawContent()
}

// shipsToolBodies reports whether the four `actions` body columns ship. It is
// deliberately its OWN predicate, NOT folded into shipsRawContent(): the body
// columns are the highest-sensitivity per-action content and were never shipped
// under FullContent/AdminManaged, so they get an independent tier the privacy
// sentinel pins separately.
func (o ShareOptions) shipsToolBodies() bool {
	return o.FullToolBodies
}

// targetAllowed reports whether the given action type may ship a raw
// target column under these options. Always true when raw content ships
// (full-content or admin-managed); otherwise true only when actionType appears
// in the allowlist (exact string match; the action_type vocabulary is
// models.ActionXxx constants like "read_file" / "edit_file" / "run_command").
func (o ShareOptions) targetAllowed(actionType string) bool {
	if o.shipsRawContent() {
		return true
	}
	for _, a := range o.TargetActionAllowlist {
		if a == actionType {
			return true
		}
	}
	return false
}

// SelectUnpushedSince reads the next batch of content-free rows above the
// given cursor, in table order (sessions, actions, api_turns, token_usage,
// guard_events), stopping once the estimated JSON size would exceed maxBytes (a single
// oversized row is still included if the batch is otherwise empty, to
// guarantee forward progress). orgID/userEmail are the enrolled identity and
// are stamped onto every row — the push is attributed to the enrolled user
// regardless of the row's locally-stored attribution columns. The returned
// Cursor carries each table's new high-water id for the rows included.
//
// Privacy posture (v1.8.0): only the allowed, content-free columns are
// selected; raw_tool_input, raw_tool_output, preceding_reasoning,
// error_message, and prompt bodies are NEVER read here. The
// content-bearing columns target / source_file / project_root / git_remote
// — and, on guard_events, reason / target_excerpt / taint_origin (guard
// spec §10.2) — are scanned (so the hash counterpart is also scanned in
// the same query), but the raw fields are zeroed in Go before the row
// enters the batch unless ShareOptions.FullContent is true (or per-action
// permitted via TargetActionAllowlist). This is the single SQL seam where
// the privacy posture is enforced (spec §1.5); the privacy invariant test
// asserts it. The remaining guard tables (guard_pins, guard_policy_state,
// guard_approvals) are NODE-LOCAL until the G13/G14 teams arc — they must
// not appear in this file (privacy sentinel enforced at the source level).
//
// share is the v1.8.0 ShareOptions; passing a zero value preserves the
// pre-v1.8 behavior would have been (raw fields shipped) but with the
// inverted default: zero value now means metadata-only. Existing callers
// that don't opt into share get the safe behavior automatically.
//
// scope is the v1.8.0 ScopeOptions; passing a zero value (both lists
// empty) means "every project ships" — the v1.7 behaviour. A non-empty
// Allowlist restricts to those project roots; a non-empty Denylist
// strips any roots matching from the result.
// nolint:gocyclo // four near-identical per-table loops (sessions, actions,
// api_turns, token_usage) each with their own SQL + per-row mapping + per-row
// privacy-strip rules; extracting helpers obscures the regular shape and
// breaks the budgetHit threading. The complexity is structural, not branchy.
func (s *Store) SelectUnpushedSince(ctx context.Context, cur PushCursor, maxBytes int64, orgID, userEmail string, share ShareOptions, scope ScopeOptions) (PushBatch, error) {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	sessionCursor, err := s.clampSessionPushCursor(ctx, cur.Sessions)
	if err != nil {
		return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: %w", err)
	}
	cur.Sessions = sessionCursor
	// Org attribution (agent migration 250, operator ruling D-43): the org
	// this batch may serve, from the LIVE enrolment. Every session-linked row
	// of another org (or personal, or unknown) is dropped from the composed
	// batch by applyOrgAttribution below, after the cursor and re-send lanes
	// have moved past it. Composing for an org the node has just left is
	// refused outright.
	dest, err := s.orgDestinationFor(ctx, orgID)
	if err != nil {
		return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: %w", err)
	}
	batch := PushBatch{Cursor: cur}
	// One budget spine for the whole envelope: cursor wires bound against
	// budget.max (unchanged semantics), snapshot wires against
	// budget.snapshotLimit via fitRows. See envelopeBudget.
	budget := &envelopeBudget{max: maxBytes, snapshotLimit: maxBytes - pushEnvelopeBudgetReserve}
	budgetHit := false
	// A fresh compose: no snapshot family's staged page or fingerprint from
	// an earlier, unaccepted compose may be promoted by this batch's commit.
	// The audience (who the batch is for) keeps the gate's held memory to
	// the enrolment, share posture and scope it was delivered under.
	s.snap.useAudience(fmt.Sprintf("%s\x00%s\x00%s\x00%+v\x00%q\x00%q", s.enrolmentEpoch(ctx), orgID, userEmail,
		share, scope.ProjectRootAllowlist, scope.ProjectRootDenylist))
	s.snap.beginCompose(budget)
	defer s.snap.endCompose()

	// fits reports whether a row of the given size may be added: always true
	// for the first row (forward progress), otherwise only within budget —
	// minus pushEnvelopeCursorSlack, because per-row jsonSize excludes the
	// inter-row commas and the envelope's own keys (the 2026-08-27
	// 693-bytes-over live catch; see the const's doc comment).
	fits := func(rowBytes int64) bool {
		if batch.RowCount() == 0 {
			return true
		}
		if budget.est+rowBytes <= budget.max-pushEnvelopeCursorSlack {
			return true
		}
		// A cursor lane stopped on the byte budget with this row still
		// waiting: the push loop re-kicks instead of sleeping (P3).
		batch.Full = true
		return false
	}

	// Scope: resolve allow/deny project roots to the set of allowed
	// project_ids once, then inline the IN-list into each table's
	// WHERE clause. When neither list is set, scopeFilter == "" and the
	// queries run with no project filter. Empty allowed set after
	// resolution (e.g. allowlist had only paths that aren't in the DB)
	// means no rows are eligible — return an empty batch immediately.
	scopeFilter, scopeNoMatch, err := s.resolveScopeFilter(ctx, scope)
	if err != nil {
		return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: resolve scope: %w", err)
	}

	// --- guard_events (guard spec §10.2 / §14.3) ---
	// Unlike the NODE-LOCAL cache_* / advisor_* tables, guard events DO
	// push — they are the fleet-visibility surface the org rollups (G14)
	// consume. The content-bearing columns (reason, target_excerpt,
	// taint_origin) are stripped here in Go, per row, unless the node
	// opted in to full-content sharing — exactly the actions.target
	// gating. target_hash and the chain links always ship (content-free
	// sha256 hex). Local row-id anchors (action_id / api_turn_id) are
	// never selected — meaningless off-node.
	//
	// Scope (control-coverage audit CG-13): the local [org_client.scope]
	// lists narrow guard events through the owning session's project, but
	// never (a) on a node whose scope the organization governs
	// (ScopeOptions.GuardEventsUnscoped: a managed node, where enforcement
	// the org cannot see is the defect), nor (b) for a SESSION-LESS
	// verdict (R-205, posture, hook-disabled, user-policy-invalid), which
	// has no project to be in or out of scope. Under a local scope such a
	// row ships metadata only (guardEventScope), so a reason naming a path
	// never leaves under a project restriction. noMatch is a scope that
	// matched no project: only the exempt rows can ship.
	composeGuardEvents := func(filter string, noMatch bool) error {
		q := `SELECT ge.id, COALESCE(ge.session_id,''), ge.ts,
		             COALESCE(ge.tool,''), COALESCE(ge.event_kind,''), ge.rule_id,
		             COALESCE(ge.category,''), COALESCE(ge.severity,''), COALESCE(ge.decision,''),
		             COALESCE(ge.degraded_from,''), COALESCE(ge.enforced,0), COALESCE(ge.source,''),
		             COALESCE(ge.target_hash,''),
		             COALESCE(ge.reason,''), COALESCE(ge.target_excerpt,''), COALESCE(ge.taint_origin,''),
		             ge.chain_prev, ge.chain_hash, COALESCE(ge.grant_id, 0)
		        FROM guard_events ge
		        LEFT JOIN sessions s ON ge.session_id = s.id
		       WHERE ge.id > ?`
		clause, stripSessionless := guardEventScope(scope, filter, noMatch)
		q += clause + ` ORDER BY ge.id ASC` //nolint:gosec // G202: clause is guardEventScope's fixed text plus the resolved integer project-id list
		rows, err := s.db.QueryContext(ctx, q, cur.GuardEvents)
		if err != nil {
			return fmt.Errorf("store.SelectUnpushedSince: guard_events: %w", err)
		}
		for rows.Next() {
			var id, enforced int64
			var r orgcontract.GuardEventRow
			if err := rows.Scan(&id, &r.SessionID, &r.Timestamp,
				&r.Tool, &r.EventKind, &r.RuleID,
				&r.Category, &r.Severity, &r.Decision,
				&r.DegradedFrom, &enforced, &r.Source,
				&r.TargetHash,
				&r.Reason, &r.TargetExcerpt, &r.TaintOrigin,
				&r.ChainPrev, &r.ChainHash, &r.GrantID); err != nil {
				_ = rows.Close()
				return fmt.Errorf("store.SelectUnpushedSince: scan guard_event: %w", err)
			}
			r.Enforced = enforced != 0
			// Privacy seam: strip the content-bearing verdict fields
			// when not opted into full-content sharing (or for a
			// session-less row shipped past a local scope). The hash
			// counterpart (already scanned) carries the dedup /
			// cardinality signal the server needs.
			if !share.shipsRawContent() || (stripSessionless && r.SessionID == "") {
				r.Reason = ""
				r.TargetExcerpt = ""
				r.TaintOrigin = ""
			}
			r.OrgID, r.UserEmail = orgID, userEmail
			sz := jsonSize(r)
			if !fits(sz) {
				break
			}
			batch.GuardEvents = append(batch.GuardEvents, r)
			batch.Cursor.GuardEvents = id
			budget.est += sz
		}
		if err := closeRows(rows); err != nil {
			return fmt.Errorf("store.SelectUnpushedSince: guard_events rows: %w", err)
		}
		return nil
	}

	if scopeNoMatch {
		// Nothing project-scoped is eligible; the CG-13 exempt guard
		// events still are.
		if err := composeGuardEvents("", true); err != nil {
			return PushBatch{}, err
		}
		if err := s.applyOrgAttribution(ctx, &batch, dest); err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: %w", err)
		}
		batch.EstBytes = budget.est
		return batch, nil
	}

	// --- envelope sections ---
	// Composed FIRST and charged to the budget, bounded to a share of the
	// envelope, so a large section (a managed node's AI tool configuration
	// inventory) can never push the serialized envelope over maxBytes after
	// the cursor lanes have filled it (the 2026-11-10 "push batch too large"
	// wedge). See orgpushsections.go.
	s.composeEnvelopeSections(ctx, &batch, budget, share)

	// --- change tracking (agent migration 140, lane R2-RESEND) ---
	// rev is the node's change-sequence snapshot, read ONCE before any row:
	// every cursor-wire row below carries it as NodeRev so the org applies a
	// row only when it is newer than the copy it holds. tracking is nil on a
	// node that is not enrolled (no floors), which disables the re-send lane.
	//
	// Tombstones (agent migration 141) settle FIRST, before the snapshot: a
	// tombstone whose identity is live again becomes an ordinary re-send at
	// a fresh sequence, which this batch's snapshot then covers.
	if err := s.settleOrgPushDeletions(ctx); err != nil {
		return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: %w", err)
	}
	rev, tracking, err := s.loadPushTracking(ctx)
	if err != nil {
		return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: %w", err)
	}
	batch.Acks = PushAcks{Rev: rev, scopeFilter: scopeFilter}
	if tracking != nil {
		batch.Acks.tracked, batch.Acks.floor = true, tracking.floor
	}

	// --- re-send lane ---
	// Rows at or below the cursor that CHANGED after they shipped (queued by
	// migration 140's triggers). Composed through the SAME select heads and
	// per-row scan + privacy strip as the cursor lane below, so a re-send is
	// byte-for-byte the shape a first send of the same row would have today.
	// Capped (pushResendRowCap rows, half the envelope) so a large queue - an
	// `observer org resync`, a backfill that rewrote many rows - drains over
	// several pushes instead of crowding out new rows.
	if tracking != nil {
		if err := s.composeResends(ctx, &batch, budget, cur, rev, *tracking, scopeFilter, share, orgID, userEmail); err != nil {
			return PushBatch{}, err
		}
		// --- tombstone + manifest lanes (agent migration 141, R2-TOMB) ---
		// Deletions the node made as corrections after pushing the rows, and
		// the resync heal's per-session identity manifests. Identity fields
		// only (hashes, ids) - never a raw path or body - and scope-filtered
		// like every other lane.
		if err := s.composeDeletions(ctx, &batch, budget, rev, scopeFilter); err != nil {
			return PushBatch{}, err
		}
		if err := s.composeManifests(ctx, &batch, budget, rev, scopeFilter); err != nil {
			return PushBatch{}, err
		}
	}

	// --- sessions ---
	if !budgetHit {
		q := sessionPushSelect + ` WHERE s.rowid > ?`
		if scopeFilter != "" {
			q += ` AND p.id IN (` + scopeFilter + `)` //nolint:gosec // G202: the fragment is formatted int64 project ids or a fixed table name; values bind as args
		}
		q += ` ORDER BY s.rowid ASC`
		rows, err := s.db.QueryContext(ctx, q, cur.Sessions)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: sessions: %w", err)
		}
		for rows.Next() {
			rowid, r, err := scanSessionPushRow(rows, share, orgID, userEmail, rev)
			if err != nil {
				_ = rows.Close()
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: scan session: %w", err)
			}
			sz := jsonSize(r)
			if !fits(sz) {
				budgetHit = true
				break
			}
			batch.Sessions = append(batch.Sessions, r)
			batch.Cursor.Sessions = rowid
			budget.est += sz
		}
		if err := closeRows(rows); err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: sessions rows: %w", err)
		}
	}

	// --- actions ---
	if !budgetHit {
		q := actionPushSelect + ` WHERE a.id > ?`
		if scopeFilter != "" {
			q += ` AND a.project_id IN (` + scopeFilter + `)` //nolint:gosec // G202: the fragment is formatted int64 project ids or a fixed table name; values bind as args
		}
		q += ` ORDER BY a.id ASC`
		rows, err := s.db.QueryContext(ctx, q, cur.Actions)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: actions: %w", err)
		}
		for rows.Next() {
			id, r, err := scanActionPushRow(rows, share, orgID, userEmail, rev)
			if err != nil {
				_ = rows.Close()
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: scan action: %w", err)
			}
			sz := jsonSize(r)
			if batch.RowCount() == 0 {
				// A lone row larger than the whole envelope would wedge the
				// queue (every envelope oversized, forever): cut its bodies.
				var keep bool
				if r, sz, keep = fitLoneCursorRow(s, budget, snapFamCursorPrefix+"actions", r, sz, shrinkActionRow); !keep {
					batch.Cursor.Actions = id
					continue
				}
			}
			if !fits(sz) {
				budgetHit = true
				break
			}
			batch.Actions = append(batch.Actions, r)
			batch.Cursor.Actions = id
			budget.est += sz
		}
		if err := closeRows(rows); err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: actions rows: %w", err)
		}
	}

	// --- api_turns ---
	if !budgetHit {
		q := apiTurnPushSelect + ` WHERE t.id > ? AND ` + apiTurnPlaneBOnly //nolint:gosec // G202: two package constants; values bind as args
		if scopeFilter != "" {
			q += ` AND t.project_id IN (` + scopeFilter + `)` //nolint:gosec // G202: the fragment is formatted int64 project ids or a fixed table name; values bind as args
		}
		q += ` ORDER BY t.id ASC`
		rows, err := s.db.QueryContext(ctx, q, cur.APITurns)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: api_turns: %w", err)
		}
		for rows.Next() {
			id, r, err := scanAPITurnPushRow(rows, share, orgID, userEmail, rev)
			if err != nil {
				_ = rows.Close()
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: scan api_turn: %w", err)
			}
			sz := jsonSize(r)
			if !fits(sz) {
				budgetHit = true
				break
			}
			batch.APITurns = append(batch.APITurns, r)
			batch.Cursor.APITurns = id
			budget.est += sz
		}
		if err := closeRows(rows); err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: api_turns rows: %w", err)
		}
	}

	// --- token_usage ---
	if !budgetHit {
		heldSQL, heldArgs := "0", []any(nil)
		if scope.Settle.active() {
			heldSQL, heldArgs = scope.Settle.heldExpr()
		}
		//nolint:gosec // G202: the head embeds heldSQL ("0" or PushSettle.heldExpr's in-package CASE, values bound via heldArgs); scopeFilter is the resolved integer project-id list.
		q := tokenUsagePushSelect(heldSQL) + ` WHERE tu.id > ?`
		if scopeFilter != "" {
			q += ` AND s.project_id IN (` + scopeFilter + `)`
		}
		q += ` ORDER BY tu.id ASC`
		rows, err := s.db.QueryContext(ctx, q, append(heldArgs, cur.TokenUsage)...)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: token_usage: %w", err)
		}
		// S10-SPEED settle holdback (pushsettle.go), SCOPED to the held
		// row's own session (2026-10-02 budget-latency arc, P3). An
		// unsettled row is the LAST token row of its session (the predicate
		// requires it), so holding it can only ever delay OTHER sessions'
		// rows behind the single id watermark. It is therefore held only
		// while nothing that is ready waits behind it: consecutive held rows
		// are buffered, and the first ready row after them ships the buffer
		// with it. A held row that ships early carries no gen_ms; since
		// agent migration 140 the stamp that lands later is RE-SENT
		// (org_push_change_token_usage covers gen_ms/gen_basis), so the
		// holdback only ever saved a round trip, never the stamp itself.
		// Held rows still at the tail stay unshipped and the cursor stops
		// before the first of them, exactly as before.
		type heldRow struct {
			id int64
			r  orgcontract.TokenUsageRow
			sz int64
		}
		var heldBuf []heldRow
		ship := func(id int64, r orgcontract.TokenUsageRow, sz int64) bool {
			if !fits(sz) {
				// token_usage is the last table; no need to set budgetHit.
				return false
			}
			batch.TokenUsage = append(batch.TokenUsage, r)
			batch.Cursor.TokenUsage = id
			budget.est += sz
			return true
		}
	tokenRows:
		for rows.Next() {
			id, held, r, err := s.scanTokenUsagePushRow(rows, share, orgID, userEmail, rev)
			if err != nil {
				_ = rows.Close()
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: scan token_usage: %w", err)
			}
			sz := jsonSize(r)
			if held {
				heldBuf = append(heldBuf, heldRow{id: id, r: r, sz: sz})
				continue
			}
			for _, h := range heldBuf {
				if !ship(h.id, h.r, h.sz) {
					break tokenRows
				}
			}
			heldBuf = heldBuf[:0]
			if !ship(id, r, sz) {
				break
			}
		}
		if err := closeRows(rows); err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: token_usage rows: %w", err)
		}
	}
	batch.Acks.recordMain(cur, batch.Cursor)

	// --- guard_events (guard spec §10.2 / §14.3) ---
	// Composed by composeGuardEvents (defined above, beside the scope
	// resolution, because a scope that matches no project still ships the
	// verdicts CG-13 exempts from it).
	if !budgetHit {
		if err := composeGuardEvents(scopeFilter, false); err != nil {
			return PushBatch{}, err
		}
	}

	// --- otel_content (native-console Phase 2b body-ingest) ---
	// Native-OTel content bodies (prompts, tool I/O). content_hash always
	// ships (content-free dedup/cardinality signal); the raw content ships
	// only under full-content / admin-managed sharing — the same per-row Go
	// strip as guard_events reason/excerpt. Scope resolves through the owning
	// session's project; a row with no session row is excluded under a scoped
	// push, like guard_events.
	if !budgetHit {
		q := `SELECT oc.id, COALESCE(oc.request_id,''), COALESCE(oc.session_id,''),
		             COALESCE(oc.tool_use_id,''), oc.kind, oc.content_hash,
		             COALESCE(oc.content,''), oc.timestamp
		        FROM otel_content oc
		        LEFT JOIN sessions s ON oc.session_id = s.id
		       WHERE oc.id > ?`
		if scopeFilter != "" {
			q += ` AND s.project_id IN (` + scopeFilter + `)` //nolint:gosec // G202: the fragment is formatted int64 project ids or a fixed table name; values bind as args
		}
		q += ` ORDER BY oc.id ASC`
		rows, err := s.db.QueryContext(ctx, q, cur.OTelContent)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: otel_content: %w", err)
		}
		for rows.Next() {
			var id int64
			var r orgcontract.OTelContentRow
			if err := rows.Scan(&id, &r.RequestID, &r.SessionID,
				&r.ToolUseID, &r.Kind, &r.ContentHash,
				&r.Content, &r.Timestamp); err != nil {
				_ = rows.Close()
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: scan otel_content: %w", err)
			}
			// Privacy seam: strip the raw body unless the node shares full
			// content (full_content / admin_managed). content_hash already
			// scanned carries the content-free signal.
			if !share.shipsRawContent() {
				r.Content = ""
			}
			r.OrgID, r.UserEmail = orgID, userEmail
			sz := jsonSize(r)
			if batch.RowCount() == 0 {
				var keep bool
				if r, sz, keep = fitLoneCursorRow(s, budget, snapFamCursorPrefix+"otel_content", r, sz, shrinkOTelContentRow); !keep {
					batch.Cursor.OTelContent = id
					continue
				}
			}
			if !fits(sz) {
				break
			}
			batch.OTelContent = append(batch.OTelContent, r)
			batch.Cursor.OTelContent = id
			budget.est += sz
		}
		if err := closeRows(rows); err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: otel_content rows: %w", err)
		}
	}

	// --- MCP relay per-record events (Agent Access P4 W4e, R14.5) ---
	// The seventh cursor wire. ONLY under shipsRawContent(): the per-record
	// rows carry the plain server/tool names and the L2 payloads AS STORED
	// (an enrolled teams/enterprise node's capture posture, R9.5 / R10.6);
	// an individual node ships none of them and its cursor stays put. Read
	// through the one-owner seam in mcprelaysummary.go - this file names no
	// relay table (the privacy sentinel forbids it). The server de-dupes a
	// replay on (source_node_key, local_record_seq, record_kind), which is
	// what makes the cursor CAS's "keep the stored cursor" branch safe here
	// exactly as it is for guard_events.
	if !budgetHit && share.shipsRawContent() {
		evs, err := s.SelectMCPRelayEvents(ctx, cur.MCPRelay, mcpRelayEventsPerBatch)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: mcp relay events: %w", err)
		}
		for i := range evs {
			r := evs[i]
			r.OrgID, r.UserEmail = orgID, userEmail
			sz := jsonSize(r)
			if batch.RowCount() == 0 {
				var keep bool
				if r, sz, keep = fitLoneCursorRow[orgcontract.MCPRelayEventRow](s, budget, snapFamCursorPrefix+"mcp_relay_events", r, sz, nil); !keep {
					batch.Cursor.MCPRelay = r.LocalRecordSeq
					continue
				}
			}
			if !fits(sz) {
				break
			}
			batch.MCPRelayEvents = append(batch.MCPRelayEvents, r)
			batch.Cursor.MCPRelay = r.LocalRecordSeq
			budget.est += sz
		}
	}

	// --- per-session rate-limit windows (lane F-WIRE) ---
	// The eighth cursor wire: the newest subscription-window observation per
	// (session, provider), so the org session drawer renders the same "% of
	// limit spent" gauge the node's session detail does. It is the
	// per-session sibling of the limit_gauge aggregate tier, so it ships under
	// the SAME consent: the node's limit_gauge opt-in (an individual node's
	// own choice, or an admin raise of it on a managed node), OR a node that
	// already ships everything (shipsRawContent(): every enrolled
	// teams/enterprise node under the full-capture ruling). An individual node
	// that never opted in ships nothing and its cursor stays put.
	//
	// Read and coalesced through the one-owner seam in limitgauge.go - this
	// file names no snapshot table (the privacy sentinel forbids it). The
	// scan is bounded (limitSnapshotsScanPerBatch rows), and the coalesced
	// rows are admitted by the same budget accounting as fits(): the first
	// row of an otherwise-empty batch always ships (forward progress), later
	// ones only within budget.max minus the cursor slack. A row that does not
	// fit stops the walk unconsumed, so the cursor never passes a window that
	// did not ship.
	if !budgetHit && (share.LimitGauge || share.shipsRawContent()) {
		cands, err := s.SelectSessionLimitSnapshots(ctx, cur.LimitSnapshots, limitSnapshotsScanPerBatch, scopeFilter)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: session limit snapshots: %w", err)
		}
		for i := range cands {
			cands[i].Row.OrgID, cands[i].Row.UserEmail = orgID, userEmail
		}
		first := batch.RowCount() == 0
		var used int64
		admit := func(extra int64) bool {
			switch {
			case extra <= 0, first && used == 0:
			case budget.est+used+extra > budget.max-pushEnvelopeCursorSlack:
				return false
			}
			used += extra
			return true
		}
		rows, next := coalesceSessionLimitSnapshots(cands, cur.LimitSnapshots, admit)
		batch.SessionLimitSnapshots = rows
		batch.Cursor.LimitSnapshots = next
		budget.est += used
	}

	// §R19.4 aggregate rollup — attached only under the node-side
	// opt-in. Computed by store.SelectRoutingSummaries (which owns the
	// node-local read; this file deliberately never names the source
	// tables — the privacy sentinel forbids it). Counts + dollars by
	// tier/reason only.
	if share.RoutingSummary && s.snapChanged(ctx, snapFamRoutingSummary) {
		sums, err := s.SelectRoutingSummaries(ctx)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: routing summaries: %w", err)
		}
		for i := range sums {
			sums[i].OrgID, sums[i].UserEmail = orgID, userEmail
		}
		batch.RoutingSummaries = fitSnapshot(s, budget, snapFamRoutingSummary, sums)
	}

	// MCP relay activity aggregate (Agent Access P4 W4e, doc3 §9.5). The
	// HMAC-only day x vserver x tool x decision x attestation counts. Two
	// postures, ONE composition site: an INDIVIDUAL node attaches it only
	// under its own mcp_activity opt-in (R8.30.b); an ENROLLED teams/
	// enterprise node attaches it by capture posture (shipsRawContent(),
	// R9.5) whatever the flag says. Composed by store.SelectMCPRelayActivity
	// (mcprelaysummary.go), which owns the read through the
	// internal/mcprelay/record seam - this file names no relay table.
	if (share.MCPActivity || share.shipsRawContent()) && s.snapChanged(ctx, snapFamMCPRelayActivity) {
		act, err := s.SelectMCPRelayActivity(ctx)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: mcp relay activity: %w", err)
		}
		for i := range act {
			act[i].OrgID, act[i].UserEmail = orgID, userEmail
		}
		batch.MCPRelayActivity = fitSnapshot(s, budget, snapFamMCPRelayActivity, act)
	}

	// Shadow-MCP discovery inventory (Agent Access P11 (c), R12.10 / R13.8 /
	// R14.6). Same two-posture gate as the relay aggregate above; the SHAPE
	// is decided here by passing shipsRawContent() in - FULL (raw locator)
	// for an enrolled teams/enterprise node, REDUCED (identity + metadata
	// only) otherwise. Composed by store.SelectMCPInventory (mcpinventory.go)
	// through the host-bound provider seam - this file names no source.
	if (share.MCPActivity || share.shipsRawContent()) && s.snapChanged(ctx, snapFamMCPInventory) {
		inv, err := s.SelectMCPInventory(ctx, orgID, share.shipsRawContent())
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: mcp inventory: %w", err)
		}
		for i := range inv {
			inv[i].OrgID, inv[i].UserEmail = orgID, userEmail
		}
		batch.MCPInventory = fitSnapshot(s, budget, snapFamMCPInventory, inv)
	}

	// The envelope-level sections (budget/component posture, the org AI tool
	// policy state and the AI tool configuration inventory) were composed and
	// charged to the budget before the cursor lanes: see composeEnvelopeSections.

	// Cache-detail aggregate (Arc 4 P5c) — attached only under the
	// cache_detail tier. Computed by store.SelectCacheSummaries (which owns
	// the node-local cache_events read; this file deliberately never names the
	// cache_* tables — the privacy sentinel forbids it). Day × model × kind
	// counts + tokens + cost delta only, no content.
	if share.CacheDetail && s.snapChanged(ctx, snapFamCacheSummary) {
		sums, err := s.SelectCacheSummaries(ctx)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: cache summaries: %w", err)
		}
		for i := range sums {
			sums[i].OrgID, sums[i].UserEmail = orgID, userEmail
		}
		batch.CacheSummaries = fitSnapshot(s, budget, snapFamCacheSummary, sums)
	}

	// Lines-of-Code aggregates (docs/plans/
	// lines-of-code-tracking-plan-2026-09-07.md §3.4). DELIBERATELY OUTSIDE
	// the shipsRawContent() block below: per plan §2 / §6 ruling 2 the counts,
	// the classifier version and the human-capture flag are the same
	// disclosure class as SessionRow.TotalActions and ship under the DEFAULT
	// metadata-only posture. The single content-adjacent field — the row's
	// language mix, which says what KIND of files a developer touched — is
	// gated here by passing share.shipsRawContent() into the composer, so the
	// extra per-language query is not even run when it will not ship.
	//
	// The composers live in internal/store/locsummary.go and own the
	// node-local per-file read; this file names that table nowhere.
	if s.snapChanged(ctx, snapFamSessionLOC) {
		sl, err := snapRows(ctx, s, snapFamSessionLOC, func(ctx context.Context) ([]orgcontract.SessionLOCRow, error) {
			return s.SelectSessionLOCSummaries(ctx, scope, share.shipsRawContent())
		})
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: session loc: %w", err)
		}
		for i := range sl {
			sl[i].OrgID, sl[i].UserEmail = orgID, userEmail
		}
		batch.SessionLOC = fitSnapshot(s, budget, snapFamSessionLOC, sl)
	}
	if s.snapChanged(ctx, snapFamLOCDays) {
		ld, err := snapRows(ctx, s, snapFamLOCDays, func(ctx context.Context) ([]orgcontract.LOCDayRow, error) {
			return s.SelectLOCDaySummaries(ctx, scope)
		})
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: loc days: %w", err)
		}
		for i := range ld {
			ld[i].OrgID, ld[i].UserEmail = orgID, userEmail
		}
		batch.LOCDays = fitSnapshot(s, budget, snapFamLOCDays, ld)
	}

	// Session quality score (BL2-ORG). Same DEFAULT metadata posture as the
	// LOC aggregates above: a rule-based score, ratios and token counts, no
	// content. Windowed on scored_at (not started_at) because the scorer
	// writes after the session's own row has usually shipped. Composed in
	// sessionqualitysummary.go.
	if s.snapChanged(ctx, snapFamSessionQuality) {
		sq, err := s.SelectSessionQualityRows(ctx, scope)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: session quality: %w", err)
		}
		for i := range sq {
			sq[i].OrgID, sq[i].UserEmail = orgID, userEmail
		}
		batch.SessionQuality = fitSnapshot(s, budget, snapFamSessionQuality, sq)
	}

	// Commit ownership (lane F-PROJ). Same DEFAULT metadata posture as the
	// LOC aggregates above: commit-sha hashes, session ids and counts. The
	// commit subject and the RAW commit sha are the gated fields, decided
	// here by passing share.shipsRawContent() into the composer; author
	// identity and paths
	// have no wire field at all. Composed in commitownersummary.go, which
	// reads the node-local commit tables only through their owning loaders.
	if s.snapChanged(ctx, snapFamCommitOwnership) {
		co, err := s.SelectCommitOwnershipRows(ctx, scope, share.shipsRawContent(), orgCommitLinkWindow)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: commit ownership: %w", err)
		}
		for i := range co {
			co[i].OrgID, co[i].UserEmail = orgID, userEmail
		}
		batch.CommitOwnership = fitSnapshot(s, budget, snapFamCommitOwnership, co)
	}

	// Delivery (commit to PR to merge, D-689). The daily COUNTS ride the
	// DEFAULT metadata posture like the commit-ownership ids above; the PR
	// identity rows (repo slug, title, URL) are composed ONLY under
	// shipsRawContent(), decided here by passing it into the composer. Both
	// come from deliverysummary.go, which reads the node-local delivery tables
	// only through their owning loaders.
	if s.snapChanged(ctx, snapFamDelivery) {
		since := time.Now().UTC().AddDate(0, 0, -deliveryOrgWindowDays)
		dd, prs, err := s.SelectDeliveryWireRows(ctx, scope, since, share.shipsRawContent())
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: delivery: %w", err)
		}
		for i := range dd {
			dd[i].OrgID, dd[i].UserEmail = orgID, userEmail
		}
		for i := range prs {
			prs[i].OrgID, prs[i].UserEmail = orgID, userEmail
		}
		batch.DeliveryDays = fitSnapshot(s, budget, snapFamDelivery, dd)
		batch.PullRequests = fitSnapshot(s, budget, snapFamDelivery, prs)
	}

	// Session task/todo checklist (W2) and vendor-login observations (W3) —
	// docs/plans/node-session-detail-trickle-up-to-org-plan-2026-09-10.md.
	// Each is attached only under its OWN tier flag, and each composes through
	// a FUNCTION CALL into the sibling file that owns the node-local read, so
	// this file never names any of the three node-local source tables behind
	// them (see internal/store/taskflowsummary.go and toolaccountsummary.go,
	// which are their one reader each).
	//
	// The SECOND gate — the plan prose and the raw account identity — is
	// passed INTO the Select as share.shipsRawContent(), so the gated columns
	// are not even read in the metadata posture. That is the whole two-level
	// tier: task_detail / tool_account_detail buy the STATUS, raw content is a
	// separate consent on top.
	if share.TaskDetail && s.snapChanged(ctx, snapFamSessionTasks) {
		ti, err := s.SelectSessionTaskItems(ctx, share.shipsRawContent())
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: session task items: %w", err)
		}
		for i := range ti {
			ti[i].OrgID, ti[i].UserEmail = orgID, userEmail
		}
		tt, err := s.SelectSessionTaskTransitions(ctx)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: session task transitions: %w", err)
		}
		for i := range tt {
			tt[i].OrgID, tt[i].UserEmail = orgID, userEmail
		}
		// ONE recompute feeding TWO wires shares a single gate entry (the
		// benchmark precedent): a truncation of either slice keeps the pair
		// dirty, so the dropped tail is recomposed next tick.
		batch.SessionTaskItems = fitSnapshot(s, budget, snapFamSessionTasks, ti)
		batch.SessionTaskTransitions = fitSnapshot(s, budget, snapFamSessionTasks, tt)
	}

	if share.ToolAccountDetail && s.snapChanged(ctx, snapFamSessionToolAccount) {
		ta, err := s.SelectSessionToolAccounts(ctx, share.shipsRawContent())
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: session tool accounts: %w", err)
		}
		for i := range ta {
			ta[i].OrgID, ta[i].UserEmail = orgID, userEmail
		}
		batch.SessionToolAccounts = fitSnapshot(s, budget, snapFamSessionToolAccount, ta)
	}

	// Per-session hook liveness (surface-gap DEC-5): its OWN tier flag, the
	// read in hookactivitysummary.go, and the config-dir hash behind the
	// same shipsRawContent() second gate passed into the Select.
	if share.HookActivity && s.snapChanged(ctx, snapFamSessionHookActivity) {
		ha, err := s.SelectSessionHookActivity(ctx, share.shipsRawContent())
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: session hook activity: %w", err)
		}
		for i := range ha {
			ha[i].OrgID, ha[i].UserEmail = orgID, userEmail
		}
		batch.SessionHookActivity = fitSnapshot(s, budget, snapFamSessionHookActivity, ha)
	}

	// The node's own update posture (enterprise-update-management plan §2.1).
	// Composed through a FUNCTION CALL into the sibling file that owns the
	// node-local read, exactly like the LOC aggregates above — so the tables
	// behind it are never named here. A nil result (the feature unwired) is
	// the pre-feature envelope, and a failure NEVER fails the push: a node
	// that cannot describe its updater must still deliver its telemetry.
	if posture, err := s.SelectUpdatePosture(ctx); err == nil {
		batch.UpdatePosture = posture
		if posture != nil {
			budget.est += jsonSize(posture)
		}
	}

	// Session-scoped enterprise wires (org-parity W3.1 verbosity / W2.1
	// cache / W2.2 process) — attached only under shipsRawContent()
	// (FullContent || AdminManaged), deliberately NOT the teams-tier detail
	// flags: session-scoped telemetry is per-developer detail the enterprise
	// posture treats as admin-visible-by-default. Each Select lives in its
	// own file and owns its node-local table reads; this file deliberately
	// never names those tables (the privacy sentinel forbids it).
	if share.shipsRawContent() {
		if s.snapChanged(ctx, snapFamSessionVerbosity) {
			sv, err := s.SelectSessionVerbositySummaries(ctx)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: session verbosity: %w", err)
			}
			for i := range sv {
				sv[i].OrgID, sv[i].UserEmail = orgID, userEmail
			}
			batch.SessionVerbositySummaries = fitSnapshot(s, budget, snapFamSessionVerbosity, sv)
		}

		if s.snapChanged(ctx, snapFamSessionCache) {
			sc, err := snapRows(ctx, s, snapFamSessionCache, s.SelectSessionCacheSummaries)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: session cache summaries: %w", err)
			}
			for i := range sc {
				sc[i].OrgID, sc[i].UserEmail = orgID, userEmail
			}
			batch.SessionCacheSummaries = fitSnapshot(s, budget, snapFamSessionCache, sc)
		}

		// The PER-EVENT timeline beside its bucketed sibling (operator
		// directive item 6). A SEPARATE snap family from snapFamSessionCache
		// even though both read one source: they are two independently
		// truncatable slices, so sharing one gate entry would let a
		// truncation of the events keep the buckets dirty forever (the
		// task-items pair share an entry precisely BECAUSE they come from one
		// recompute; these are two). The Select re-applies the
		// shipsRawContent() gate itself.
		if s.snapChanged(ctx, snapFamSessionCacheEvents) {
			ce, err := snapRows(ctx, s, snapFamSessionCacheEvents, func(ctx context.Context) ([]orgcontract.SessionCacheEventRow, error) {
				return s.SelectSessionCacheEvents(ctx, share)
			})
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: session cache events: %w", err)
			}
			for i := range ce {
				ce[i].OrgID, ce[i].UserEmail = orgID, userEmail
			}
			batch.SessionCacheEvents = fitSnapshot(s, budget, snapFamSessionCacheEvents, ce)
		}

		if s.snapChanged(ctx, snapFamSessionProcess) {
			sp, err := snapRows(ctx, s, snapFamSessionProcess, s.SelectSessionProcessRows)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: session processes: %w", err)
			}
			for i := range sp {
				sp[i].OrgID, sp[i].UserEmail = orgID, userEmail
			}
			// The per-row metric-samples ring is already capped in the SELECT;
			// this second guard drops it across the WHOLE slice when the rows
			// would otherwise overrun the remaining snapshot budget, so the
			// far-more-valuable process tree / metadata ships rather than being
			// truncated off the tail by fitSnapshot to make room for sparklines.
			dropProcessMetricSamplesIfOverBudget(budget, sp)
			batch.SessionProcesses = fitSnapshot(s, budget, snapFamSessionProcess, sp)
		}

		// The process capture budget's rollups + per-session counters (layer
		// O1): ONE gated recompute feeding two slices, like the benchmark
		// pair. The stats rows go first: they are small, never capped, and
		// they are what keeps the org's totals exact when the rollup rows are
		// truncated by the budget. The rollup Select re-applies the
		// shipsRawContent() gate to its one content column itself.
		if s.snapChanged(ctx, snapFamSessionProcessCapture) {
			// One read of the pair, so a page reuses both halves together.
			pair, err := snapRows(ctx, s, snapFamSessionProcessCapture, func(ctx context.Context) ([]processCaptureRead, error) {
				cs, err := s.SelectSessionProcessCaptureStatsRows(ctx)
				if err != nil {
					return nil, fmt.Errorf("session process capture stats: %w", err)
				}
				ru, err := s.SelectSessionProcessRollupRows(ctx, share)
				if err != nil {
					return nil, fmt.Errorf("session process rollups: %w", err)
				}
				return []processCaptureRead{{Stats: cs, Rollups: ru}}, nil
			})
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: %w", err)
			}
			cs, ru := pair[0].Stats, pair[0].Rollups
			for i := range cs {
				cs[i].OrgID, cs[i].UserEmail = orgID, userEmail
			}
			for i := range ru {
				ru[i].OrgID, ru[i].UserEmail = orgID, userEmail
			}
			batch.SessionProcessCaptureStats = fitSnapshot(s, budget, snapFamSessionProcessCapture, cs)
			batch.SessionProcessRollups = fitSnapshot(s, budget, snapFamSessionProcessCapture, ru)
		}

		// Wave-3 per-developer enterprise wires (advisor / patterns /
		// benchmarks / compression / routing-dev / codeintel-dev /
		// terminals+remote / guard pins+approvals). Each Select lives in its
		// own file and owns its node-local table reads; this file names none
		// of them. All windowed/snapshot recomputes with idempotent server
		// upserts — no cursor effect.
		//
		// Each is additionally guarded by the Track R2 change-detection gate
		// (internal/store/orgsnapgate.go), so an unchanged family costs one
		// O(1) probe instead of its full recompute. The ADVISOR wire is the
		// deliberate exception: it is a snapshot of the injected advisor
		// provider rather than a SQL recompute, no honest cheap probe exists
		// over its inputs, and its org rollup windows on `pushed_at` — so it
		// keeps the pre-R2 every-tick behaviour and stays on bare fitRows.
		as, err := s.SelectAdvisorSuggestionRows(ctx)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: advisor suggestions: %w", err)
		}
		for i := range as {
			as[i].OrgID, as[i].UserEmail = orgID, userEmail
		}
		batch.AdvisorSuggestions = fitRows(budget, as)

		if s.snapChanged(ctx, snapFamProjectPatterns) {
			pp, err := s.SelectProjectPatternRows(ctx)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: project patterns: %w", err)
			}
			for i := range pp {
				pp[i].OrgID, pp[i].UserEmail = orgID, userEmail
			}
			batch.ProjectPatterns = fitSnapshot(s, budget, snapFamProjectPatterns, pp)
		}

		// Benchmarks are ONE recompute feeding TWO wire families, so they
		// share a single gate entry: a truncation of either slice keeps the
		// pair dirty.
		if s.snapChanged(ctx, snapFamBenchmark) {
			bruns, batts, err := s.SelectBenchmarkOrgRows(ctx)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: benchmark rows: %w", err)
			}
			for i := range bruns {
				bruns[i].OrgID, bruns[i].UserEmail = orgID, userEmail
			}
			for i := range batts {
				batts[i].OrgID, batts[i].UserEmail = orgID, userEmail
			}
			batch.BenchmarkRuns = fitSnapshot(s, budget, snapFamBenchmark, bruns)
			batch.BenchmarkAttempts = fitSnapshot(s, budget, snapFamBenchmark, batts)
		}

		if s.snapChanged(ctx, snapFamCompressionStats) {
			cs, err := s.SelectCompressionStatRows(ctx)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: compression stats: %w", err)
			}
			for i := range cs {
				cs[i].OrgID, cs[i].UserEmail = orgID, userEmail
			}
			batch.CompressionStats = fitSnapshot(s, budget, snapFamCompressionStats, cs)
		}

		if s.snapChanged(ctx, snapFamRoutingDev) {
			rd, err := s.SelectRoutingDevRows(ctx)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: routing dev: %w", err)
			}
			for i := range rd {
				rd[i].OrgID, rd[i].UserEmail = orgID, userEmail
			}
			batch.RoutingDevRows = fitSnapshot(s, budget, snapFamRoutingDev, rd)
		}

		// The per-developer codeintel wire is the codeintel_detail tier at
		// per-project grain (org-parity W2.4), so it rides that tier's own
		// consent as well as shipsRawContent() (it carries the raw project
		// root): codeintel_detail is the EFFECTIVE value here, the node's
		// opt-in or an org-raised extract.codeintel on a managed node
		// (lowerShareOptions). With the tier off the aggregate is neither
		// shipped nor read (operator ruling L-451, 2026-12-02; it replaces
		// the 2026-08-24 ruling that shipped it on full_content alone).
		if share.CodeintelDetail && s.snapChanged(ctx, snapFamCodeintelDev) {
			cd, err := snapRows(ctx, s, snapFamCodeintelDev, s.SelectCodeintelDevRows)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: codeintel dev: %w", err)
			}
			for i := range cd {
				cd[i].OrgID, cd[i].UserEmail = orgID, userEmail
			}
			batch.CodeintelDevRows = fitSnapshot(s, budget, snapFamCodeintelDev, cd)
		}

		if s.snapChanged(ctx, snapFamTerminalRuns) {
			tr, err := s.SelectTerminalRunRows(ctx)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: terminal runs: %w", err)
			}
			for i := range tr {
				tr[i].OrgID, tr[i].UserEmail = orgID, userEmail
			}
			batch.TerminalRuns = fitSnapshot(s, budget, snapFamTerminalRuns, tr)
		}

		if s.snapChanged(ctx, snapFamTerminalCommands) {
			tc, err := s.SelectTerminalCommandRows(ctx)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: terminal commands: %w", err)
			}
			for i := range tc {
				tc[i].OrgID, tc[i].UserEmail = orgID, userEmail
			}
			batch.TerminalCommands = fitSnapshot(s, budget, snapFamTerminalCommands, tc)
		}

		if s.snapChanged(ctx, snapFamRemoteAuditRows) {
			ra, err := s.SelectRemoteAuditRows(ctx)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: remote audit: %w", err)
			}
			for i := range ra {
				ra[i].OrgID, ra[i].UserEmail = orgID, userEmail
			}
			batch.RemoteAudit = fitSnapshot(s, budget, snapFamRemoteAuditRows, ra)
		}

	}

	// The guard pin and approval registers (W5.2): what a developer's node
	// trusts and the exceptions in force against the guard policy. They ship
	// whole under raw content and on every MANAGED node, whatever its content
	// posture (managed policy visibility G2, and the 2026-11-12 ruling that a
	// managed node ships full content: the organization has absolute
	// visibility there). Nothing is blanked on either path, so a pin row's
	// Name always agrees with its PinKey (kind:name:client), the server's
	// upsert key (review finding 3, 2026-11-12: a blanked name used to land
	// under a key that still carried it).
	if share.shipsRawContent() || share.Managed {
		if s.snapChanged(ctx, snapFamGuardPins) {
			gp, err := s.SelectGuardPinRows(ctx)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: guard pins: %w", err)
			}
			for i := range gp {
				gp[i].OrgID, gp[i].UserEmail = orgID, userEmail
			}
			batch.GuardPins = fitSnapshot(s, budget, snapFamGuardPins, gp)
		}

		if s.snapChanged(ctx, snapFamGuardApprovals) {
			ga, err := s.SelectGuardApprovalRows(ctx)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: guard approvals: %w", err)
			}
			for i := range ga {
				ga[i].OrgID, ga[i].UserEmail = orgID, userEmail
			}
			batch.GuardApprovals = fitSnapshot(s, budget, snapFamGuardApprovals, ga)
		}
	}

	// Codeintel-detail aggregate (Arc 4 P5f) — attached only under the
	// codeintel_detail tier. Computed by store.SelectCodeintelSummaries (which
	// owns the node-local codeintel_* read; this file deliberately never names
	// the codeintel_* tables — the privacy sentinel forbids it). Per
	// project-hash × language file/symbol/edge STRUCTURE counts only — no
	// symbol name, fqn, signature, or raw path.
	if share.CodeintelDetail && s.snapChanged(ctx, snapFamCodeintelSummary) {
		sums, err := snapRows(ctx, s, snapFamCodeintelSummary, s.SelectCodeintelSummaries)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: codeintel summaries: %w", err)
		}
		for i := range sums {
			sums[i].OrgID, sums[i].UserEmail = orgID, userEmail
		}
		batch.CodeintelSummaries = fitSnapshot(s, budget, snapFamCodeintelSummary, sums)
	}

	// Process-detail aggregate (Arc 4 P5g) — attached only under the
	// process_detail tier. Computed by store.SelectProcessSummaries (which owns
	// the node-local process_runs read; this file deliberately never names the
	// process_* tables — the privacy sentinel forbids it). Per day × tool
	// run/exit/duration counts only — no exe path, argv, cwd, network body, or
	// hash.
	if share.ProcessDetail && s.snapChanged(ctx, snapFamProcessSummary) {
		sums, err := s.SelectProcessSummaries(ctx)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: process summaries: %w", err)
		}
		for i := range sums {
			sums[i].OrgID, sums[i].UserEmail = orgID, userEmail
		}
		batch.ProcessSummaries = fitSnapshot(s, budget, snapFamProcessSummary, sums)
	}

	// Terminal-detail aggregates (Arc 4 P5h) — attached only under the
	// terminal_detail tier. Computed by store.SelectTerminalSummaries /
	// SelectRemoteAuditSummaries (which own the node-local terminal_* /
	// remote_audit reads; this file deliberately never names those tables — the
	// privacy sentinel forbids them AND they carry dedicated never-ships tests).
	// Content-free counts only. Shipping these is the deliberate, reviewed
	// reversal of the raw tables' never-ships pin — the raw rows still never
	// cross, only these aggregates under this explicit tier.
	if share.TerminalDetail {
		if s.snapChanged(ctx, snapFamTerminalSummary) {
			tsums, err := s.SelectTerminalSummaries(ctx)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: terminal summaries: %w", err)
			}
			for i := range tsums {
				tsums[i].OrgID, tsums[i].UserEmail = orgID, userEmail
			}
			batch.TerminalSummaries = fitSnapshot(s, budget, snapFamTerminalSummary, tsums)
		}

		if s.snapChanged(ctx, snapFamRemoteAuditSummary) {
			rsums, err := s.SelectRemoteAuditSummaries(ctx)
			if err != nil {
				return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: remote audit summaries: %w", err)
			}
			for i := range rsums {
				rsums[i].OrgID, rsums[i].UserEmail = orgID, userEmail
			}
			batch.RemoteAuditSummaries = fitSnapshot(s, budget, snapFamRemoteAuditSummary, rsums)
		}

		// The sandbox posture aggregate (sandbox plan v2 section 8.4) rides
		// the same tier; composeSandboxPosture owns its read and composes
		// nothing while the sandbox module is inactive.
		days, capRow, err := s.composeSandboxPosture(ctx, budget, orgID, userEmail)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: sandbox posture: %w", err)
		}
		batch.SandboxPosture, batch.SandboxCapability = days, capRow
		if capRow != nil {
			budget.est += jsonSize(capRow)
		}
	}

	// The sandbox egress refusal counts (audit CG-15, decision D-11): per
	// day x tier x closed rule, counts only, from a MANAGED node only (the
	// org's signed sandbox body decides the tier and the allowed ranges
	// there). composeSandboxEgressCounts owns the node-local read; this file
	// never names the refusal tables (decision D6, privacy sentinel).
	if share.Managed {
		erows, err := s.composeSandboxEgressCounts(ctx, budget, orgID, userEmail)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: sandbox egress counts: %w", err)
		}
		batch.SandboxEgressRefusals = erows
	}

	// The security pillar wire (security plan 7.4): composeSecurity owns the
	// sec_* reads behind the SecurityOrgProviders seam and composes nothing
	// while the security module is inactive or the share level is off.
	if err := s.composeSecurity(ctx, &batch, budget, orgID, userEmail, share, scope); err != nil {
		return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: security: %w", err)
	}

	// Routing-detail aggregate (Arc 4 P5d) — attached only under the
	// routing_detail tier. Computed by store.SelectRoutingDetail (which owns
	// the node-local router_decisions read; this file never names that table).
	// Model-id-bearing per-decision aggregate, distinct from the model-id-free
	// RoutingSummaries above.
	if share.RoutingDetail && s.snapChanged(ctx, snapFamRoutingDetail) {
		dets, err := s.SelectRoutingDetail(ctx)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: routing details: %w", err)
		}
		for i := range dets {
			dets[i].OrgID, dets[i].UserEmail = orgID, userEmail
		}
		batch.RoutingDetails = fitSnapshot(s, budget, snapFamRoutingDetail, dets)
	}

	// Predictions / limit-gauge aggregate (Arc 4 P5e) — attached only under the
	// limit_gauge tier. Computed by store.SelectLimitGauges (which owns the
	// node-local limit_snapshots read; this file never names that table).
	// Per day × provider utilization stats only, no scope/session/headers.
	if share.LimitGauge && s.snapChanged(ctx, snapFamLimitGauge) {
		gauges, err := s.SelectLimitGauges(ctx)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: limit gauges: %w", err)
		}
		for i := range gauges {
			gauges[i].OrgID, gauges[i].UserEmail = orgID, userEmail
		}
		batch.LimitGauges = fitSnapshot(s, budget, snapFamLimitGauge, gauges)
	}

	// Org-tier observability rollups (obs-org-tier plan §2). Each tier is
	// reached ONLY through the injected obs provider seam — this file names
	// no obs_* table (the read lives in internal/obs/store, which owns the
	// schema), so the privacy sentinel's source-walk stays green, exactly
	// like the RoutingSummaries composition above. A nil provider (obs
	// compiled out via no_obs, or disabled) makes every tier a no-op.
	if err := s.composeObsTiers(ctx, &batch, budget, orgID, userEmail, share); err != nil {
		return PushBatch{}, err
	}

	// Network rows carry the largest fields in the enterprise snapshot
	// (request/response bodies). Compose them LAST and — uniquely among the
	// snapshot wires — push the remaining budget DOWN into the selector as well,
	// because their SQL cost is per-BODY: every other snapshot wire reads
	// metadata-sized rows where measuring-then-truncating in fitRows is cheap,
	// while this one would materialise megabytes per row just to discard them.
	// The in-Go fitRows pass still runs, so the wire obeys the same spine as
	// every other family; the Bounded selector is a scan-side early exit on top.
	//
	// This wire is also the one the Track R2 gate saves the most on, and the
	// one where "truncated" must not be mistaken for "delivered": it can lose
	// its tail INSIDE the scan (the Bounded selector's byte ceiling) as well as
	// in fitRows, so the selector reports that separately and the gate keeps
	// the family dirty until the whole snapshot has actually shipped.
	if share.shipsRawContent() && budget.remainingSnapshot() > 0 && s.snapChanged(ctx, snapFamSessionNetwork) {
		// Rows already accepted in this family's open paging cycle (or too
		// large for any envelope) are skipped INSIDE the scan, so they do not
		// spend its byte ceiling and the page moves forward each tick.
		skip := func(r orgcontract.SessionNetworkEventRow) bool {
			r.OrgID, r.UserEmail = orgID, userEmail
			return snapSkipRow(s, budget, snapFamSessionNetwork, r)
		}
		sne, scanTruncated, err := s.selectSessionNetworkEventsBounded(ctx, budget.remainingSnapshot(), skip)
		if err != nil {
			return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: session network events: %w", err)
		}
		for i := range sne {
			sne[i].OrgID, sne[i].UserEmail = orgID, userEmail
		}
		s.snap.recomputed(snapFamSessionNetwork, !scanTruncated)
		batch.SessionNetworkEvents = fitSnapshot(s, budget, snapFamSessionNetwork, sne)
	}

	// The oversized-row report (orgsnapoversize.go), for org status/doctor.
	s.persistOrgPushOversized(ctx)

	// D-43: only the destination org's sessions leave (authorityorgkey.go).
	if err := s.applyOrgAttribution(ctx, &batch, dest); err != nil {
		return PushBatch{}, fmt.Errorf("store.SelectUnpushedSince: %w", err)
	}

	batch.EstBytes = budget.est
	return batch, nil
}

// composeResends is the RE-SEND lane of SelectUnpushedSince (agent migration
// 140): rows at or below the cursor that changed after they shipped, oldest
// changes first, through the SAME select heads and scan*PushRow privacy strip
// as the cursor lane. Only queue rows with seq <= rev are read (a newer change
// waits for the next batch, which will carry a newer rev). Bounded by
// pushResendRowCap and half the envelope.
func (s *Store) composeResends(ctx context.Context, batch *PushBatch, budget *envelopeBudget, cur PushCursor, rev int64, tr pushTracking, scopeFilter string, share ShareOptions, orgID, userEmail string) error {
	limit := (budget.max - pushEnvelopeCursorSlack) / 2
	n := 0
	fits := func(sz int64) bool {
		if batch.RowCount() == 0 {
			return true
		}
		return n < pushResendRowCap && budget.est+sz <= limit
	}
	// add scans one row and appends it when it fits; ok=false means the
	// lane is full.
	type addFn func(rows *sql.Rows) (id int64, ok bool, err error)
	lanes := []struct {
		table, head, idExpr, scopeExpr string
		ceil                           int64
		add                            addFn
		extra                          string // an additional AND predicate, or ""
	}{
		{"sessions", sessionPushSelect, "s.rowid", "p.id", cur.Sessions, func(rows *sql.Rows) (int64, bool, error) {
			id, r, err := scanSessionPushRow(rows, share, orgID, userEmail, rev)
			if err != nil {
				return 0, false, err
			}
			sz := jsonSize(r)
			if !fits(sz) {
				return 0, false, nil
			}
			batch.Sessions = append(batch.Sessions, r)
			budget.est += sz
			return id, true, nil
		}, ""},
		{"token_usage", tokenUsagePushSelect("0"), "tu.id", "s.project_id", cur.TokenUsage, func(rows *sql.Rows) (int64, bool, error) {
			id, _, r, err := s.scanTokenUsagePushRow(rows, share, orgID, userEmail, rev)
			if err != nil {
				return 0, false, err
			}
			sz := jsonSize(r)
			if !fits(sz) {
				return 0, false, nil
			}
			batch.TokenUsage = append(batch.TokenUsage, r)
			budget.est += sz
			return id, true, nil
		}, ""},
		{"api_turns", apiTurnPushSelect, "t.id", "t.project_id", cur.APITurns, func(rows *sql.Rows) (int64, bool, error) {
			id, r, err := scanAPITurnPushRow(rows, share, orgID, userEmail, rev)
			if err != nil {
				return 0, false, err
			}
			sz := jsonSize(r)
			if !fits(sz) {
				return 0, false, nil
			}
			batch.APITurns = append(batch.APITurns, r)
			budget.est += sz
			return id, true, nil
		}, apiTurnPlaneBOnly},
		{"actions", actionPushSelect, "a.id", "a.project_id", cur.Actions, func(rows *sql.Rows) (int64, bool, error) {
			id, r, err := scanActionPushRow(rows, share, orgID, userEmail, rev)
			if err != nil {
				return 0, false, err
			}
			sz := jsonSize(r)
			if batch.RowCount() == 0 {
				// The lone-row rule of the cursor lane: a re-sent row larger
				// than the envelope ships with its bodies cut, never wedges.
				var keep bool
				if r, sz, keep = fitLoneCursorRow(s, budget, snapFamCursorPrefix+"actions", r, sz, shrinkActionRow); !keep {
					return id, true, nil
				}
			}
			if !fits(sz) {
				return 0, false, nil
			}
			batch.Actions = append(batch.Actions, r)
			budget.est += sz
			return id, true, nil
		}, ""},
	}
	for _, l := range lanes {
		floor, tracked := tr.floor[l.table]
		if !tracked || n >= pushResendRowCap {
			continue
		}
		q := l.head + pushChangesFilter(l.table, l.idExpr) //nolint:gosec // G202: the fragment is formatted int64 project ids or a fixed table name; values bind as args
		if l.extra != "" {
			q += ` AND ` + l.extra
		}
		if scopeFilter != "" {
			q += ` AND ` + l.scopeExpr + ` IN (` + scopeFilter + `)`
		}
		q += ` ORDER BY ` + l.idExpr + ` ASC`
		rows, err := s.db.QueryContext(ctx, q, rev, l.ceil, floor, pushResendRowCap-n)
		if err != nil {
			return fmt.Errorf("store.SelectUnpushedSince: resend %s: %w", l.table, err)
		}
		full := false
		for rows.Next() {
			id, ok, err := l.add(rows)
			if err != nil {
				_ = rows.Close()
				return fmt.Errorf("store.SelectUnpushedSince: resend scan %s: %w", l.table, err)
			}
			if !ok {
				full = true
				break
			}
			n++
			batch.Acks.addResent(l.table, id)
		}
		if err := closeRows(rows); err != nil {
			return fmt.Errorf("store.SelectUnpushedSince: resend %s rows: %w", l.table, err)
		}
		if full {
			break
		}
	}
	return nil
}

// Cursor-wire SELECT heads (SELECT list + FROM/JOIN, no WHERE). The cursor
// lane in SelectUnpushedSince and the re-send lane in composeResends both
// build their queries from these and both decode through the matching
// scan*PushRow below, so there is ONE column list and ONE per-row privacy
// strip per table: a re-sent row can never ship a column (or a raw value)
// that a first send of the same row would not.
const sessionPushSelect = `SELECT s.rowid, s.id,
		             COALESCE(p.root_path_hash,''), COALESCE(p.git_remote_hash,''),
		             COALESCE(p.root_path,''),      COALESCE(p.git_remote,''),
		             s.tool,
		             COALESCE(s.model,''), COALESCE(s.git_branch,''), s.started_at,
		             COALESCE(s.ended_at,''), COALESCE(s.total_actions,0),
		             COALESCE(p.git_upstream_remote_hash,''), COALESCE(p.git_remote_owner_hash,''),
		             COALESCE(p.git_upstream_owner_hash,''), COALESCE(p.root_commit_hash,''),
		             COALESCE(p.content_fingerprint_hash,''), COALESCE(p.git_upstream_remote,''),
		             COALESCE(s.workspace_hash,''), COALESCE(s.workspace,''), COALESCE(s.is_worktree,0),
		             COALESCE(s.surface,''), COALESCE(s.surface_host,''), COALESCE(s.tool_version,''),
		             COALESCE(s.parent_thread_id,''), COALESCE(s.tool_version_last,''),
		             COALESCE(s.execution_location,''), COALESCE(s.vendor_session_ref,'')
		        FROM sessions s JOIN projects p ON s.project_id = p.id`

const actionPushSelect = `SELECT a.id, a.session_id,
		             COALESCE(a.target_hash,''), COALESCE(a.source_file_hash,''),
		             COALESCE(a.source_file,''), COALESCE(a.source_event_id,''),
		             a.timestamp, a.tool, a.action_type,
		             COALESCE(a.target,''),
		             COALESCE(a.turn_index,0), COALESCE(a.success,1), COALESCE(a.duration_ms,0),
		             COALESCE(a.is_sidechain,0),
		             COALESCE(a.raw_tool_input,''), COALESCE(a.raw_tool_output,''),
		             COALESCE(a.preceding_reasoning,''), COALESCE(a.error_message,''),
		             COALESCE(json_extract(a.metadata,'$.effort_level'),''),
		             COALESCE(json_extract(a.metadata,'$.stop_reason'),''),
		             COALESCE(a.message_id,'')
		        FROM actions a`

// apiTurnPlaneBOnly is the Plane A source discriminator on the api_turns push
// (D6, F10): a row a Plane A (hosted-app observability) source wrote is a
// hosted app's spend, not the developer's coding spend, so it never ships on
// the Plane B wire in any share mode. Plane A data reaches the org only
// through its own opt-in obs tiers (ObsOrgProviders). Since the merge-only
// rule no writer creates such a row and agent migration 256 relocated the
// legacy ones to api_turns_planea_legacy, so this is defence in depth. The
// cursor lane, the re-send lane, the eligible count and the change-queue
// garbage sweep (orgpushresend.go) all apply it, so a queued change to such a
// row is swept rather than wedging the re-send head.
var apiTurnPlaneBOnly = `NOT ` + PlaneATurnSourceSQL("t")

const apiTurnPushSelect = `SELECT t.id, COALESCE(t.session_id,''),
		             COALESCE(p.root_path_hash,''), COALESCE(p.root_path,''),
		             t.timestamp,
		             t.provider, COALESCE(t.model,''), COALESCE(t.request_id,''),
		             t.input_tokens, t.output_tokens, COALESCE(t.cache_read_tokens,0),
		             COALESCE(t.cache_creation_tokens,0), COALESCE(t.cache_creation_1h_tokens,0),
		             COALESCE(t.web_search_requests,0), COALESCE(t.cost_usd,0),
		             COALESCE(t.message_count,0), COALESCE(t.tool_use_count,0),
		             COALESCE(t.system_prompt_hash,''), COALESCE(t.message_prefix_hash,''),
		             COALESCE(t.time_to_first_token_ms,0), COALESCE(t.total_response_ms,0),
		             COALESCE(t.stop_reason,''), COALESCE(t.http_status,0), COALESCE(t.error_class,''),
		             COALESCE(t.route,''), COALESCE(t.routing_generation,0), COALESCE(t.authority_source,''),
		             COALESCE(t.request_class,'')
		        FROM api_turns t LEFT JOIN projects p ON t.project_id = p.id`

// tokenUsagePushSelect is the token_usage head. heldSQL is the S10-SPEED
// settle-holdback expression ("0" when the holdback is off, and always "0"
// on the re-send lane, which never holds).
func tokenUsagePushSelect(heldSQL string) string {
	//nolint:gosec // G202: heldSQL is "0" or PushSettle.heldExpr's in-package CASE with ?-placeholders (values bound by the caller).
	return `SELECT tu.id, tu.session_id,
		             COALESCE(p.root_path_hash,''), COALESCE(p.root_path,''),
		             tu.timestamp, tu.tool,
		             COALESCE(tu.model,''), COALESCE(tu.input_tokens,0), COALESCE(tu.output_tokens,0),
		             COALESCE(tu.cache_read_tokens,0), COALESCE(tu.cache_creation_tokens,0),
		             COALESCE(tu.cache_creation_1h_tokens,0), COALESCE(tu.reasoning_tokens,0),
		             COALESCE(tu.web_search_requests,0), COALESCE(tu.estimated_cost_usd,0),
		             tu.source, COALESCE(tu.reliability,'unknown'),
		             COALESCE(tu.source_file_hash,''), COALESCE(tu.source_file,''),
		             COALESCE(tu.source_event_id,''), COALESCE(tu.message_id,''),
		             COALESCE(tu.is_sidechain,0), COALESCE(tu.fast,0), COALESCE(tu.turn_id,''),
		             COALESCE(tu.gen_ms,0), COALESCE(tu.gen_basis,''),
		             ` + heldSQL + `
		        FROM token_usage tu
		        LEFT JOIN sessions s ON tu.session_id = s.id
		        LEFT JOIN projects p ON s.project_id = p.id`
}

// scanSessionPushRow decodes one sessionPushSelect row into its wire shape,
// applying the sessions privacy strip. rev is stamped as NodeRev.
func scanSessionPushRow(rows *sql.Rows, share ShareOptions, orgID, userEmail string, rev int64) (int64, orgcontract.SessionRow, error) {
	var rowid int64
	var r orgcontract.SessionRow
	var isWorktree int
	if err := rows.Scan(&rowid, &r.ID,
		&r.ProjectRootHash, &r.GitRemoteHash,
		&r.ProjectRoot, &r.GitRemote,
		&r.Tool,
		&r.Model, &r.GitBranch, &r.StartedAt, &r.EndedAt, &r.TotalActions,
		&r.GitUpstreamRemoteHash, &r.GitRemoteOwnerHash,
		&r.GitUpstreamOwnerHash, &r.RootCommitHash,
		&r.ContentFingerprintHash, &r.GitUpstreamRemote,
		&r.WorkspaceHash, &r.Workspace, &isWorktree,
		&r.Surface, &r.SurfaceHost, &r.ToolVersion,
		&r.ParentThreadID, &r.ToolVersionLast,
		&r.ExecutionLocation, &r.VendorSessionRef); err != nil {
		return 0, r, err
	}
	r.IsWorktree = isWorktree != 0
	// Closed-vocabulary gate on the capture-surface HOST (PRIV-2,
	// codebase audit 2026-09-16). surface_host ships in EVERY posture
	// on the grounds that it is a bounded host token; this is what
	// makes that true rather than merely conventional. Unrecognized ⇒
	// "other"; empty stays empty (unstamped, not unknown-host). See
	// knownSurfaceHosts at the bottom of this file.
	//
	// The one OPEN host is an own agent's name (P-228, internal/ownagent):
	// a developer-chosen string that can encode a client or a project, so
	// it ships raw only under shipsRawContent() and as a stable hash
	// otherwise. Decided by the value's own prefix, never by the tool.
	if wire, ok := ownagent.WireSurfaceHost(r.SurfaceHost, share.shipsRawContent()); ok {
		r.SurfaceHost = wire
	} else {
		r.SurfaceHost = surfaceHostForWire(r.SurfaceHost)
	}
	// Privacy seam: strip raw paths when not opted into full-content
	// sharing. The hash counterparts (already scanned) carry the
	// signal the server needs. git_branch is stripped outright — it has
	// no hash counterpart and no server feature keys on it, yet branch
	// names routinely encode client/codename/ticket identifiers, so in
	// the default metadata-only posture it must not ship raw (it was
	// previously leaking, inconsistent with git_remote here).
	// git_upstream_remote / workspace (Project Identity Resolver v2,
	// §3.2) join the same strip: they are the ONLY two resolver-v2
	// fields with a raw counterpart on the wire. The other resolver-v2
	// fields (the four owner/root-commit/fingerprint hashes plus
	// IsWorktree) have no raw counterpart at all — they stay above
	// this gate and always ship, exactly like ProjectRootHash /
	// GitRemoteHash do. root_commit_sha and content_fingerprint (the
	// raw pre-images) are never selected into r in the first place.
	// Capture surface (W1, agent 107 / server 139) is likewise NOT in
	// this strip: surface is a closed vocabulary (models.KnownSurface)
	// and surface_host a bounded host token, so they are METADATA and
	// ship in every posture. Empty stays empty — an unstamped session
	// must reach the org as UNKNOWN, never as a defaulted "cli".
	// tool_version (server 161 / pg 0027) joins the same unconditional
	// bucket: it is not a closed vocabulary like surface, but it is a
	// bounded, non-prose, vendor-authored token
	// (internal/store/toolversion.go::validToolVersion rejects
	// whitespace/control chars/prose before it ever lands in the
	// column), so it carries no developer-authored content risk and
	// ships in every posture, same as AgentVersion already does for
	// the Observer binary itself. tool_version_last (agent 162 / server
	// 232 / pg 0099) is the same token class, the latest build seen in
	// the session, so it ships unconditionally too. parent_thread_id (server 162 / pg
	// 0028) joins the same unconditional bucket for a different
	// reason: it is not a closed vocabulary or a bounded token, it
	// is an OPAQUE vendor-minted session id, and the child session
	// it points at already ships as its own row on the wire — so
	// shipping the pointer adds structure (fan-out), not content.
	// forked_from_id / thread_source (the fact/kind of a fork) stay
	// NODE-LOCAL and are deliberately not selected above.
	// execution_location / vendor_session_ref (cloud-agents arc, agent 240
	// / server 300 / pg 0170) join the unconditional bucket too: the
	// location is a closed vocabulary (models.KnownExecutionLocation, the
	// surface reasoning) and the reference an opaque vendor-minted session
	// id bounded by orgcontract.ValidVendorSessionRef (the parent_thread_id
	// reasoning). Both are validated on write by SetSessionExecution; empty
	// stays empty, an unstamped session reaches the org as UNKNOWN.
	if !share.shipsRawContent() {
		r.ProjectRoot = ""
		r.GitRemote = ""
		r.GitBranch = ""
		r.GitUpstreamRemote = ""
		r.Workspace = ""
	}
	r.OrgID, r.UserEmail = orgID, userEmail
	r.NodeRev = rev
	return rowid, r, nil
}

// scanActionPushRow decodes one actionPushSelect row into its wire shape,
// applying the actions privacy strip. rev is stamped as NodeRev.
func scanActionPushRow(rows *sql.Rows, share ShareOptions, orgID, userEmail string, rev int64) (int64, orgcontract.ActionRow, error) {
	var id, success, sidechain int64
	var r orgcontract.ActionRow
	if err := rows.Scan(&id, &r.SessionID,
		&r.TargetHash, &r.SourceFileHash,
		&r.SourceFile, &r.SourceEventID,
		&r.Timestamp, &r.Tool, &r.ActionType,
		&r.Target, &r.TurnIndex,
		&success, &r.DurationMs, &sidechain,
		&r.RawToolInput, &r.RawToolOutput,
		&r.PrecedingReasoning, &r.ErrorMessage,
		&r.EffortLevel, &r.StopReason, &r.MessageID); err != nil {
		return 0, r, err
	}
	r.Success = success != 0
	r.IsSidechain = sidechain != 0
	// Privacy seam:
	//   - SourceFile is a filesystem path → strip when not opted in.
	//   - Target is per-action: in full-content mode, always ship;
	//     in metadata-only mode, ship only when the action type is
	//     in the explicit TargetActionAllowlist (e.g. read_file).
	//   - The four body columns ship ONLY under the distinct
	//     shipsToolBodies() tier (never under shipsRawContent alone).
	if !share.shipsRawContent() {
		r.SourceFile = ""
	}
	if !share.targetAllowed(r.ActionType) {
		r.Target = ""
	}
	if !share.shipsToolBodies() {
		r.RawToolInput = ""
		r.RawToolOutput = ""
		r.PrecedingReasoning = ""
		r.ErrorMessage = ""
	}
	r.OrgID, r.UserEmail = orgID, userEmail
	r.NodeRev = rev
	return id, r, nil
}

// scanAPITurnPushRow decodes one apiTurnPushSelect row into its wire shape,
// applying the api_turns privacy strip. rev is stamped as NodeRev.
func scanAPITurnPushRow(rows *sql.Rows, share ShareOptions, orgID, userEmail string, rev int64) (int64, orgcontract.APITurnRow, error) {
	var id int64
	var r orgcontract.APITurnRow
	if err := rows.Scan(&id, &r.SessionID,
		&r.ProjectRootHash, &r.ProjectRoot,
		&r.Timestamp, &r.Provider,
		&r.Model, &r.RequestID, &r.InputTokens, &r.OutputTokens, &r.CacheReadTokens,
		&r.CacheCreationTokens, &r.CacheCreation1hTokens, &r.WebSearchRequests, &r.CostUSD,
		&r.MessageCount, &r.ToolUseCount, &r.SystemPromptHash, &r.MessagePrefixHash,
		&r.TimeToFirstTokenMS, &r.TotalResponseMS, &r.StopReason, &r.HTTPStatus,
		&r.ErrorClass,
		// Plane B per-turn authority stamps (content-free metadata,
		// always shipped — never gated by shipsRawContent below).
		&r.Route, &r.RoutingGeneration, &r.AuthoritySource, &r.RequestClass); err != nil {
		return 0, r, err
	}
	if !share.shipsRawContent() {
		r.ProjectRoot = ""
	}
	r.OrgID, r.UserEmail = orgID, userEmail
	r.NodeRev = rev
	return id, r, nil
}

// scanTokenUsagePushRow decodes one tokenUsagePushSelect row into its wire
// shape, applying the token_usage privacy strip and push-time pricing. held
// reports the settle-holdback column. rev is stamped as NodeRev.
func (s *Store) scanTokenUsagePushRow(rows *sql.Rows, share ShareOptions, orgID, userEmail string, rev int64) (int64, bool, orgcontract.TokenUsageRow, error) {
	var id int64
	var fast, sidechain, held int
	var r orgcontract.TokenUsageRow
	if err := rows.Scan(&id, &r.SessionID,
		&r.ProjectRootHash, &r.ProjectRoot,
		&r.Timestamp, &r.Tool,
		&r.Model, &r.InputTokens, &r.OutputTokens, &r.CacheReadTokens, &r.CacheCreationTokens,
		&r.CacheCreation1hTokens, &r.ReasoningTokens, &r.WebSearchRequests, &r.EstimatedCostUSD,
		&r.Source, &r.Reliability,
		&r.SourceFileHash, &r.SourceFile,
		&r.SourceEventID, &r.MessageID, &sidechain, &fast, &r.TurnID,
		&r.GenMs, &r.GenBasis, &held); err != nil {
		return 0, false, r, err
	}
	// W1 (agent 087 / server 139): the sub-agent flag is METADATA — one
	// bool over a row that already ships — so it rides UNCONDITIONALLY,
	// above the content gate, exactly like ActionRow.IsSidechain does.
	r.IsSidechain = sidechain != 0
	// §7 follow-up (server 160 / pg 0026): turn_id is an opaque
	// grouping id, METADATA by construction — rides UNCONDITIONALLY,
	// same posture as IsSidechain/MessageID (r.TurnID already scanned
	// above; nothing further to gate here). GenMs/GenBasis (server 174
	// / pg 0040) are the same posture — a duration + closed enum,
	// already scanned above; nothing further to gate here either.
	if !share.shipsRawContent() {
		r.ProjectRoot = ""
		r.SourceFile = ""
	}
	// G1-COST(b): price the row at push time when the adapter stored
	// $0 (most hook/transcript adapters do — the node prices
	// read-side, the org rollup SUMs the column). Fills the EXISTING
	// estimated_cost_usd field; no wire-shape change. The node-local
	// `fast` flag is a pricing input only, never a wire field.
	s.priceTokenUsageRow(&r, fast != 0)
	r.OrgID, r.UserEmail = orgID, userEmail
	r.NodeRev = rev
	return id, held != 0, r, nil
}

// composeObsTiers attaches the opt-in org-tier observability rollups to the
// batch via the injected obs provider seam (Store.obsOrg). It is the single
// composition point; it deliberately holds no obs_* table names (the reads are
// owned by internal/obs/store and returned as plain orgcontract rows). Each
// tier gates on its own ShareOptions flag AND on the provider being wired.
func (s *Store) composeObsTiers(ctx context.Context, batch *PushBatch, budget *envelopeBudget, orgID, userEmail string, share ShareOptions) error {
	p := s.obsOrg
	since := orgcontract.ObsCursor{SinceDay: time.Now().UTC().AddDate(0, 0, -obsOrgWindowDays).Format("2006-01-02")}
	// T1 — aggregate rollup (content-free; windowed-recompute, idempotent).
	if share.ObsSummary && p.Summaries != nil {
		rows, err := p.Summaries(ctx, obsOrgWindowDays)
		if err != nil {
			return fmt.Errorf("store.SelectUnpushedSince: obs summaries: %w", err)
		}
		for i := range rows {
			rows[i].OrgID, rows[i].UserEmail = orgID, userEmail
		}
		batch.ObsSummaries = fitRows(budget, rows)
	}
	// T2 — trace/span structure (hashes only; no bodies ever).
	if err := s.composeObsSpans(ctx, batch, budget, orgID, userEmail, share, since); err != nil {
		return err
	}
	// T3 — raw span content (content gated by shipsRawContent(); hash always).
	if share.ObsContent && p.Content != nil {
		rows, err := p.Content(ctx, since, obsOrgRowCap)
		if err != nil {
			return fmt.Errorf("store.SelectUnpushedSince: obs content: %w", err)
		}
		for i := range rows {
			rows[i].OrgID, rows[i].UserEmail = orgID, userEmail
			if !share.shipsRawContent() {
				rows[i].Content = "" // hash-only when raw content isn't shared
			}
		}
		batch.ObsContent = fitRows(budget, rows)
	}
	// T4 — eval-run health (content-free summaries).
	if share.ObsEvalSummary && p.EvalRuns != nil {
		rows, err := p.EvalRuns(ctx, obsOrgWindowDays)
		if err != nil {
			return fmt.Errorf("store.SelectUnpushedSince: obs eval runs: %w", err)
		}
		for i := range rows {
			rows[i].OrgID, rows[i].UserEmail = orgID, userEmail
		}
		batch.ObsEvalRuns = fitRows(budget, rows)
	}
	// T5 — per-end-user spend (org-budget guardrails plan §2.1). The end-user
	// id is PII, so this tier rides ONLY under ObsSummary AND shipsRawContent()
	// — mirroring how the ObsTraces ProjectRoot raw value rides under
	// ObsTraces + shipsRawContent above. Gating on ObsSummary (rather than a
	// standalone flag) keeps it a facet of the aggregate opt-in; the
	// shipsRawContent() gate is what makes the PII disclosure explicit.
	if share.ObsSummary && share.shipsRawContent() && p.EndUserSpend != nil {
		rows, err := p.EndUserSpend(ctx, obsOrgWindowDays)
		if err != nil {
			return fmt.Errorf("store.SelectUnpushedSince: obs enduser spend: %w", err)
		}
		for i := range rows {
			rows[i].OrgID, rows[i].UserEmail = orgID, userEmail
		}
		batch.ObsEndUserSpend = fitRows(budget, rows)
	}
	// T6 — input-admission verdicts + policy snapshots (Plane-A admission org
	// tier, gap-audit §2.1 / #1a). Windowed like T2/T3 (since = now-window).
	// The verdict PII/prose columns (Tenant/EndUser/ReasonExcerpt) are stripped
	// here under !shipsRawContent() — mirroring the ObsContent body strip and
	// the guard reason/excerpt strip in SelectUnpushedSince; the policy Body is
	// admin-authored config and ALWAYS ships (like RoutingPolicyDoc.Body).
	if err := s.composeObsAdmission(ctx, batch, budget, orgID, userEmail, share, since); err != nil {
		return err
	}
	// T7 — per-item eval scores (Plane-A eval-run detail org tier, gap-audit §1
	// / §2.2 / §6). Windowed like T2/T3/T6 (since = now-window). The item
	// content excerpts (InputExcerpt/ExpectedExcerpt/OutputExcerpt/Rationale)
	// are stripped here under !shipsRawContent() — mirroring the ObsContent body
	// strip and the admission PII/prose strip above; the score metadata and the
	// content_hash always ship.
	if err := s.composeObsEvalItems(ctx, batch, budget, orgID, userEmail, share, since); err != nil {
		return err
	}
	if err := s.composeObsEgress(ctx, batch, budget, orgID, userEmail, share, since); err != nil {
		return err
	}
	return nil
}

// composeObsSpans attaches the T2 trace/span structure tier (hashes only; no
// bodies). Gated on ObsTraces + the Spans provider being wired; project_root
// raw values ride only under shipsRawContent(). Extracted from composeObsTiers
// to keep that function's cyclomatic complexity in check.
func (s *Store) composeObsSpans(ctx context.Context, batch *PushBatch, budget *envelopeBudget, orgID, userEmail string, share ShareOptions, since orgcontract.ObsCursor) error {
	if !share.ObsTraces || s.obsOrg.Spans == nil {
		return nil
	}
	sb, err := s.obsOrg.Spans(ctx, since, obsOrgRowCap)
	if err != nil {
		return fmt.Errorf("store.SelectUnpushedSince: obs spans: %w", err)
	}
	for i := range sb.Traces {
		// Attribution + the T2 gate in one owner (orgcontract): project_root,
		// end user, tenant, tags and metadata ride raw only under
		// shipsRawContent(), and so do the end-user / tenant hashes (D23).
		sb.Traces[i].PrepareForWire(orgID, userEmail, share.shipsRawContent())
	}
	for i := range sb.Spans {
		sb.Spans[i].OrgID, sb.Spans[i].UserEmail = orgID, userEmail
	}
	for i := range sb.Events {
		sb.Events[i].OrgID, sb.Events[i].UserEmail = orgID, userEmail
	}
	batch.ObsTraces = fitRows(budget, sb.Traces)
	batch.ObsSpans = fitRows(budget, sb.Spans)
	batch.ObsSpanEvents = fitRows(budget, sb.Events)
	return nil
}

// composeObsAdmission attaches the T6 input-admission verdicts + policy
// snapshots tier. Gated on ObsAdmission + the Admission provider. The verdict
// PII/prose columns (Tenant/EndUser/ReasonExcerpt) are stripped under
// !shipsRawContent(); the admin-authored policy Body always ships. Extracted
// from composeObsTiers to keep that function's cyclomatic complexity in check.
func (s *Store) composeObsAdmission(ctx context.Context, batch *PushBatch, budget *envelopeBudget, orgID, userEmail string, share ShareOptions, since orgcontract.ObsCursor) error {
	if !share.ObsAdmission || s.obsOrg.Admission == nil {
		return nil
	}
	ab, err := s.obsOrg.Admission(ctx, since, obsOrgRowCap)
	if err != nil {
		return fmt.Errorf("store.SelectUnpushedSince: obs admission: %w", err)
	}
	for i := range ab.Events {
		ab.Events[i].OrgID, ab.Events[i].UserEmail = orgID, userEmail
		if !share.shipsRawContent() {
			ab.Events[i].Tenant = ""
			ab.Events[i].EndUser = ""
			ab.Events[i].ReasonExcerpt = ""
		}
	}
	for i := range ab.Policies {
		ab.Policies[i].OrgID, ab.Policies[i].UserEmail = orgID, userEmail
	}
	batch.ObsAdmissionEvents = fitRows(budget, ab.Events)
	batch.ObsAdmissionPolicies = fitRows(budget, ab.Policies)
	return nil
}

// composeObsEvalItems attaches the T7 per-item eval scores tier. Gated on
// ObsEvalItems + the EvalItems provider. The item content excerpts are stripped
// under !shipsRawContent(); score metadata + content_hash always ship. Extracted
// from composeObsTiers to keep that function's cyclomatic complexity in check.
func (s *Store) composeObsEvalItems(ctx context.Context, batch *PushBatch, budget *envelopeBudget, orgID, userEmail string, share ShareOptions, since orgcontract.ObsCursor) error {
	if !share.ObsEvalItems || s.obsOrg.EvalItems == nil {
		return nil
	}
	eb, err := s.obsOrg.EvalItems(ctx, since, obsOrgRowCap)
	if err != nil {
		return fmt.Errorf("store.SelectUnpushedSince: obs eval items: %w", err)
	}
	for i := range eb.Items {
		eb.Items[i].OrgID, eb.Items[i].UserEmail = orgID, userEmail
		if !share.shipsRawContent() {
			eb.Items[i].InputExcerpt = ""
			eb.Items[i].ExpectedExcerpt = ""
			eb.Items[i].OutputExcerpt = ""
			eb.Items[i].Rationale = ""
		}
	}
	batch.ObsEvalItems = fitRows(budget, eb.Items)
	return nil
}

// composeObsEgress attaches the T8 egress-routing decision feed (W5.3).
// Gated on ObsEgress + the Egress provider. Tenant/User (the only
// PII-shaped columns) are stripped under !shipsRawContent(); everything
// else ships whenever the tier is on, mirroring composeObsAdmission.
func (s *Store) composeObsEgress(ctx context.Context, batch *PushBatch, budget *envelopeBudget, orgID, userEmail string, share ShareOptions, since orgcontract.ObsCursor) error {
	if !share.ObsEgress || s.obsOrg.Egress == nil {
		return nil
	}
	eb, err := s.obsOrg.Egress(ctx, since, obsOrgRowCap)
	if err != nil {
		return fmt.Errorf("store.SelectUnpushedSince: obs egress: %w", err)
	}
	for i := range eb.Events {
		eb.Events[i].OrgID, eb.Events[i].UserEmail = orgID, userEmail
		if !share.shipsRawContent() {
			eb.Events[i].Tenant = ""
			eb.Events[i].User = ""
		}
	}
	batch.ObsEgressDecisions = fitRows(budget, eb.Events)
	return nil
}

// resolveScopeFilter turns the configured project_root allowlist /
// denylist into a SQL fragment that can be AND-ed into per-table WHERE
// clauses. Returns:
//
//   - filter: an empty string when no scope is configured (everything
//     ships), or e.g. "AND p.id IN (1,3,5)" otherwise. The caller's
//     queries use alias `p` for the projects table; for the actions
//     and api_turns paths, swap `p.id` for `a.project_id` /
//     `t.project_id` directly.
//   - noMatch: true when an allowlist was configured but no project
//     root in the DB matches; the caller should short-circuit to an
//     empty batch (the operator asked for nothing).
//   - err: a real I/O error reading the projects table.
//
// Values come from a config-file allow/denylist (not user input), so
// the IN-list is rendered inline — modernc/sqlite has no native array
// binding and a single per-token bind would explode for hundreds of
// roots. Project IDs are integers, so injection is impossible by
// construction.
func (s *Store) resolveScopeFilter(ctx context.Context, scope ScopeOptions) (filter string, noMatch bool, err error) {
	if !scope.IsScoped() {
		return "", false, nil
	}
	roots, err := s.projectIDsByRoot(ctx)
	if err != nil {
		return "", false, err
	}
	var ids []int64
	if len(scope.ProjectRootAllowlist) > 0 {
		seen := make(map[int64]bool)
		for _, rp := range scope.ProjectRootAllowlist {
			if id, ok := roots[rp]; ok && !seen[id] {
				ids = append(ids, id)
				seen[id] = true
			}
		}
		if len(ids) == 0 {
			return "", true, nil
		}
	} else {
		// No allowlist → start from every project, then subtract denied.
		for _, id := range roots {
			ids = append(ids, id)
		}
	}
	if len(scope.ProjectRootDenylist) > 0 {
		denied := make(map[int64]bool)
		for _, rp := range scope.ProjectRootDenylist {
			if id, ok := roots[rp]; ok {
				denied[id] = true
			}
		}
		filtered := ids[:0]
		for _, id := range ids {
			if !denied[id] {
				filtered = append(filtered, id)
			}
		}
		ids = filtered
		if len(ids) == 0 {
			return "", true, nil
		}
	}
	var b strings.Builder
	for i, id := range ids {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatInt(id, 10))
	}
	return b.String(), false, nil
}

// projectIDsByRoot returns the {root_path → project_id} map.
func (s *Store) projectIDsByRoot(ctx context.Context) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, root_path FROM projects`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]int64)
	for rows.Next() {
		var id int64
		var rp string
		if err := rows.Scan(&id, &rp); err != nil {
			return nil, err
		}
		out[rp] = id
	}
	return out, rows.Err()
}

// envelopeBudget is the ONE byte budget threaded through every wire family
// composed into a PushBatch. It exists because of the 2026-08-26 host-crash
// incident: the network-events wire composed a full 7-day body snapshot with no
// envelope budget at all (233–253 MB against a 1 MiB configured maximum), the
// server verified the signature over its truncated read, every push failed as
// an auth error, and the backoff re-materialised the identical snapshot each
// cycle. Bounding one wire fixed that wire; bounding EVERY wire through a
// shared spine is what stops the next one reintroducing it.
//
// Two ceilings, deliberately:
//
//   - max is the caller's hard ceiling ([org_client].max_push_bytes). The six
//     CURSOR wires (sessions/actions/api_turns/token_usage/guard_events/
//     otel_content) bound against it directly and keep their forward-progress
//     exception (a single oversized row still ships when the batch is otherwise
//     empty) — their cursor semantics are unchanged by the spine.
//   - snapshotLimit is max minus pushEnvelopeBudgetReserve, the room left for
//     envelope field names, separators, cursors, and identity strings. Every
//     SNAPSHOT/AGGREGATE wire composes against it via fitRows, so the sum of
//     all of them can never consume the reserve the exact serialized check in
//     orgclient needs.
//
// orgclient's exact serialized-length check remains the final authority; this
// source-side spine is what prevents allocating hundreds of megabytes merely to
// discover the batch cannot be sent.
type envelopeBudget struct {
	est           int64
	max           int64
	snapshotLimit int64
}

// remainingSnapshot is the bytes still available to snapshot wires. It can go
// negative once the cursor wires have consumed the whole envelope; callers that
// pass it to a Bounded selector must check for > 0 first.
func (b *envelopeBudget) remainingSnapshot() int64 { return b.snapshotLimit - b.est }

// fitRows returns the leading prefix of rows that fits the remaining snapshot
// budget, advancing b.est by exactly the kept rows' JSON size. It is the ONE
// mechanism every snapshot/aggregate wire uses; a wire that appends to PushBatch
// without going through it is the defect this spine exists to prevent (pinned by
// TestPushBatchWireFamiliesAllBudgeted).
//
// Rows are kept prefix-first, so a truncated wire drops its TAIL in whatever
// order its owning SELECT produced — most-recent-first for the windowed wires
// (network events, terminal runs, remote audit, benchmarks), key-ordered for the
// grouped aggregates (day/model/session buckets). Truncation is never data loss:
// every snapshot wire is a windowed or whole-snapshot recompute that the server
// upserts by natural key. A bare fitRows caller (the ungated advisor and obs
// tiers) re-composes the same prefix on the next tick; every GATED family goes
// through fitSnapshot (orgsnapgate.go), which pages: the next tick skips the
// rows the server already accepted, so the tail actually ships. Only the six
// cursor wires carry unrepeatable progress, and they do not use this path.
func fitRows[T any](b *envelopeBudget, rows []T) []T {
	for i := range rows {
		sz := jsonSize(rows[i])
		if b.est+sz > b.snapshotLimit {
			if i == 0 {
				return nil
			}
			return rows[:i]
		}
		b.est += sz
	}
	return rows
}

// dropProcessMetricSamplesIfOverBudget clears the high-volume MetricSamplesJSON
// ring on every session-process row when the slice would not otherwise fit the
// remaining snapshot budget. The ring is a display-only sparkline the server
// upserts by natural key (recomposed on the next tick), so dropping it is never
// data loss; the process tree, timing, and resource counters on the same row
// are worth far more per byte and must survive when the envelope is tight. This
// runs BEFORE fitSnapshot so the fit is computed against the reduced rows; if
// the rows already fit, it is a no-op and the samples ship.
func dropProcessMetricSamplesIfOverBudget(b *envelopeBudget, rows []orgcontract.SessionProcessRow) {
	total := int64(0)
	for i := range rows {
		total += jsonSize(rows[i])
		if b.est+total > b.snapshotLimit {
			// Over budget: the rest of the window need not be marshalled
			// to know it (a busy node's window is thousands of rows).
			for j := range rows {
				rows[j].MetricSamplesJSON = ""
			}
			return
		}
	}
}

// jsonSize returns the marshalled byte length of v, used to budget a batch.
func jsonSize(v any) int64 {
	b, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	return int64(len(b))
}

// closeRows closes rows and returns the first of any iteration or close error.
func closeRows(rows *sql.Rows) error {
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	return rows.Close()
}

// readMeta returns the schema_meta value for key, or "" if absent.
func (s *Store) readMeta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM schema_meta WHERE key = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return v, nil
}

// surfaceHostOther is what an out-of-vocabulary sessions.surface_host becomes
// on the wire (PRIV-2, codebase audit 2026-09-16). It is deliberately a
// non-empty token distinct from "": empty means UNSTAMPED (the session's origin
// was never grounded, the honest unknown the W1 canary pins), while "other"
// means "stamped with something this seam does not recognize". Collapsing the
// two would make an unrecognized value look like no capture at all.
const surfaceHostOther = "other"

// knownSurfaceHosts is the CLOSED wire vocabulary for sessions.surface_host.
//
// Why a gate exists at all: `surface` is refused outside models.KnownSurface by
// the store's own writer, but surface_host has never had a counterpart check —
// internal/store/surface.go says so in as many words ("SurfaceHost is free-form
// (lowercase token by convention)"). It nevertheless ships UNGATED under every
// posture, including the metadata-only teams default, on the stated grounds
// that it is "a bounded host token" that "can never carry a path, a prompt or a
// branch name". That was a convention, not a constraint: one adapter resolving
// a host from a directory name, a client_name or a vendor suffix could put an
// arbitrary string on a wire that ships in EVERY posture. This is the
// constraint.
//
// Why it is a hand-maintained ALLOW-LIST and not a call into the producers'
// tables: a gate that automatically admits whatever the producer emits gates
// nothing. The whole value is that this list is independent of the resolution
// tables in internal/adapter/* and internal/platform/{vscodehost,jetbrainshost}
// — a new host token has to be looked at by someone editing THIS file before it
// can cross to an org.
//
// The failure mode is COARSENING, never a leak: an unlisted token ships as
// "other", so the org sees a session it cannot attribute to a product rather
// than a value nobody reviewed. Adding a row is the fix when that happens; the
// vocabulary below is grounded on every token the adapters emit as of
// 2026-09-16.
var knownSurfaceHosts = map[string]bool{
	// VS Code family (internal/platform/vscodehost).
	"vscode":          true,
	"vscode-insiders": true,
	"vscode-remote":   true,
	"vscodium":        true,
	"cursor":          true,
	"cursor-remote":   true,
	// The Windsurf and Kiro Remote server layouts (vscodehost, surface-gap
	// IDE-1, 2026-10-28): fixed product tokens from that table, reviewed
	// here like their vscode-remote / cursor-remote siblings.
	"windsurf-remote": true,
	"kiro-remote":     true,
	"windsurf":        true,
	"kiro":            true,
	"qoder":           true,
	"trae":            true,
	// JetBrains family (internal/platform/jetbrainshost) + the generic token
	// an adapter stamps when it knows "a JetBrains IDE" but not which.
	"jetbrains":                true,
	"jetbrains-idea":           true,
	"jetbrains-pycharm":        true,
	"jetbrains-webstorm":       true,
	"jetbrains-goland":         true,
	"jetbrains-clion":          true,
	"jetbrains-rider":          true,
	"jetbrains-phpstorm":       true,
	"jetbrains-rubymine":       true,
	"jetbrains-rustrover":      true,
	"jetbrains-datagrip":       true,
	"jetbrains-dataspell":      true,
	"jetbrains-android-studio": true,
	// Other editors / editor-shaped hosts.
	"neovim": true,
	"zed":    true,
	"ide":    true,
	// Hosts the registry's coding-surface rows name before any adapter
	// stamps them (integration.CodingSurfaces, surface-gap lane
	// w8-registry, 2026-10-28): Xcode 26.3+ Intelligence, Visual Studio,
	// Eclipse and Emacs agent-shell. Fixed product tokens, reviewed here so
	// the first producer that stamps one ships it verbatim.
	"xcode":         true,
	"visual-studio": true,
	"eclipse":       true,
	"emacs":         true,
	// Claude Code (internal/adapter/claudecode): the CLI, Claude Desktop's
	// own tab, and the Agent SDK tokens ("sdk-ts" ⇒ "ts"). An SDK token this
	// list has not caught up with coarsens to "other".
	//
	// "cli" is entrypoint "sdk-cli": Claude Code's own headless / print mode
	// (`claude -p`), which the adapter resolves to surface=sdk, host=cli.
	// It was missing here, so every such session read `sdk · cli` on the
	// node and `sdk · other` on the org (MCP audit #4c, 2026-09-27; 22 of
	// the grounding host's claude-code sessions carry it). A fixed vendor
	// token, not a path or free text.
	"claude":         true,
	"claude-desktop": true,
	// Claude Code cloud sessions started through the API / MCP (entrypoint
	// "remote", cloud-agents lane CA-B4, grounded 2026-10-31): surface web,
	// host "claude-remote". A fixed vendor-derived token, never a path or
	// free text. ("remote_desktop" reuses "claude-desktop" above.)
	"claude-remote": true,
	// Claude Code cloud sessions started from the Claude mobile app
	// (entrypoint "remote_mobile", grounded live 2026-10-31 for CA-D20):
	// surface mobile, host "claude-mobile". A fixed vendor-derived token.
	"claude-mobile": true,
	"sdk":           true,
	"ts":            true,
	"py":            true,
	"cli":           true,
	// Codex + its Open Interpreter rebadge (internal/adapter/codex).
	"codex-cli":        true,
	"codex-exec":       true,
	"codex-desktop":    true,
	"open-interpreter": true,
	// Per-adapter hosts.
	"antigravity":      true,
	"antigravity-cli":  true,
	"cline-api":        true,
	"cline-cli":        true,
	"cline-core":       true,
	"cline-desktop":    true,
	"cline-enterprise": true,
	"cline-kanban":     true,
	"cline-subagent":   true,
	"cline-web":        true,
	// Cline Cloud Agents (cloud-agents lane CA-V6, 2026-11-01): a session
	// the cline-cloud connector pulls keeps tool "cline" and is told apart
	// by this fixed product token (CA-D15).
	"cline-cloud": true,
	"copilot-cli": true,
	// The GitHub Copilot coding agent (cloud-agents decision CA-D15,
	// 2026-10-31): a cloud task pulled by the copilot-agent connector keeps
	// tool "copilot" and is told apart by this fixed product token.
	"copilot-coding-agent": true,
	"cursor-agent":         true,
	"devin-desktop":        true,
	"factory-desktop":      true,
	"freebuff":             true,
	"freebuff-desktop":     true,
	"junie-cli":            true,
	"kiro-cli":             true,
	"kiro-crew":            true,
	"poolside-cli":         true,
	"qoder-work":           true,
	"vibe":                 true,
	// vtcode full-auto `auto-task-<n>` sessions (internal/adapter/vtcode,
	// 2026-10-21): surface cli, host vtcode-auto. A fixed vendor token.
	"vtcode-auto": true,
	// A Warp cloud agent run pulled by the warp-cloud connector (cloud-agents
	// lane CA-V1, the CA-D15 pattern): a Claude Code or Codex harness run
	// keeps its tool and is told apart by this fixed product token.
	"warp-cloud": true,
	// A Qoder Cloud Agents session pulled by the qoder-cloud connector
	// (cloud-agents lane CA-V2, decision CA-D15): it keeps tool "qoder"
	// and is told apart by this fixed product token.
	"qoder-cloud": true,
}

// surfaceHostForWire applies the closed vocabulary to one stored
// sessions.surface_host (PRIV-2). Empty passes through as empty — an unstamped
// session must reach the org as UNKNOWN, never as a defaulted host — and every
// other unrecognized value becomes surfaceHostOther.
func surfaceHostForWire(stored string) string {
	if stored == "" || knownSurfaceHosts[stored] {
		return stored
	}
	return surfaceHostOther
}

// SurfaceHostShipsVerbatim reports whether a stored sessions.surface_host
// token crosses the org wire as itself (it is in knownSurfaceHosts) rather
// than coarsening to "other". Exported for PRODUCER-side drift guards only:
// a producer's test asserts every host token it can mint ships verbatim, so a
// new token fails a test and gets reviewed into the list above instead of
// silently reading "other" on the org (the MCP audit #4c class). It never
// widens the gate: the list itself stays hand-maintained.
func SurfaceHostShipsVerbatim(host string) bool {
	return knownSurfaceHosts[host]
}
