// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 SuperBased

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

// orgsnapgate.go is Track R2 of the steady-state CPU remediation
// (docs/plans/observer-steady-state-cpu-remediation-plan-2026-08-26.md), the
// systemic answer to the audit's §6 finding: every SNAPSHOT wire family in
// orgpush.go re-runs its full window/whole-table recompute on EVERY push tick,
// independent of change rate. Track R1 made the three worst recomputes cheap;
// it did not change the invariant that the whole family runs O(window) work per
// tick forever, and grows with each new wire.
//
// The gate is a per-daemon, IN-MEMORY change-detection layer with three levers,
// applied in this order:
//
//  1. Freshness floor (maxSkipAge). A family that has not been recomputed for
//     this long is ALWAYS recomputed, however clean its probe looks. This is
//     what keeps a skipped family's server-side `pushed_at` advancing: two
//     rollup reads (rollup.CodeintelForUser / rollup.DevCodeintel and
//     rollup.AdvisorFleet) window on `pushed_at`, so a family that stops being
//     re-pushed for longer than the dashboard window silently renders as
//     missing even though the server never deleted the row. The floor is
//     deliberately an hour against day-scale dashboard windows.
//  2. Cadence knob (minInterval, [org_client] snapshot_interval_seconds). A
//     family recomputes at most this often EVEN WHEN DIRTY, bounding worst-case
//     CPU on a constantly-changing node where the probe never skips. Owned by
//     the push loop (orgclient sets it via Store.SetOrgSnapshotInterval); the
//     store only applies it.
//  3. Change probe. A cheap per-source-family fingerprint (typically a
//     COALESCE(MAX(id),0) index-endpoint seek) compared against the value
//     recorded at the last SUCCESSFUL push. Equal → skip.
//
// FAIL-OPEN BY CONSTRUCTION (plan constraint 4). Every uncertain path degrades
// to "recompute", which is today's behaviour: a nil gate, an unregistered
// family, a probe error, a never-committed family, and a clock that moved
// backwards all return true. Nothing here can ever degrade to "silently ship
// nothing".
//
// COMMIT-ON-SUCCESS. A recompute records a PENDING fingerprint; only
// Store.CommitPushedSnapshots (called by orgclient.PushOnce after the server
// accepts the batch, and on the empty-batch path where there is nothing to
// deliver) promotes pending → committed. A failed push therefore leaves every
// family dirty and the next tick recomposes it — the batch the server never saw
// is never treated as delivered.
//
// TRUNCATION IS NOT DELIVERY, AND A TRUNCATED FAMILY PAGES. When a family's
// rows do not all fit the envelope's snapshot budget, fitSnapshot ships the
// undelivered rows that fit and marks the family NOT committable, so the gate
// keeps it dirty. Each composed row is staged for the tick as (natural key,
// digest of its wire JSON); CommitPushedSnapshots records, once the server has
// accepted the batch, the digest the server now holds for each natural key,
// and the family stays OPEN (forced to recompute every tick, past the cadence
// knob and the probe) until a tick composes it completely. The next tick's
// recompute skips every row whose CURRENT digest is the one accepted for its
// key, so the page moves forward instead of re-shipping the same prefix: the defect this replaces cut a deterministic recompute at
// the same row on every push, so the tail never shipped, the family never
// committed, and every push was a full-size envelope (the demo box,
// 2026-10-24, 87 GB of archived 1,127-row session_loc prefixes). Once every row
// of a recompute is delivered the family commits, its delivered set is
// dropped, and it goes quiet until its probe changes or the freshness floor
// starts a new cycle. A family in snapHeldFamilies keeps the delivered set
// across cycles instead (snapEntry.held), so its next cycle ships only the
// rows that changed; snapHeldMaxAge, a restart and a new enrolment bound
// how long that memory is trusted.
//
// Why per natural key and not an offset: the org server applies every snapshot
// family as a per-row upsert by the row's natural key (internal/orgserver/
// ingest; no family is a whole-set replace), so delivering pages in any order
// converges on what one unbounded push would leave. snapNaturalKeys mirrors
// each wire row's server conflict key. A row whose content changed mid-cycle
// has a new digest and ships again; a row that changed A to B and back to A
// ships again too, because the server holds B for that key (a bare digest set
// would have taken A as delivered). A row that only moved within the
// recompute's order (a sliding window) is not skipped by accident, as an
// offset would; and a family that keeps changing still converges as long as
// each tick's changes fit a page. Fields that carry the compose time
// (snapVolatileFields) are left out of the digest, or such a family would look
// changed on every compose and never page.
//
// FAIL-OPEN STILL HOLDS. A tick that composes a family COMPLETELY closes its
// cycle (accepted state dropped) whether or not the probe produced a
// fingerprint to commit, so a family whose probe keeps failing ships on every
// tick, page by page, exactly as it did before paging; it is never silenced. The wire shape is
// unchanged, so an old server sees exactly the prefix-truncated pushes it
// always could.
//
// A row larger than the WHOLE snapshot budget can never ship. It is reported
// once (a warning and the gate's oversized-row tally) and settled for the cycle, so
// it no longer blocks every row behind it or keeps the family open forever.
//
// The paging state lives here, in memory, like the rest of the gate: a restart
// starts a fresh cycle that re-ships the family once, which the server's
// upserts absorb.
//
// PRIVACY / MODULE BOUNDARY. This file names NO source table. Each family's
// probe SQL lives in that family's own Select* file — the same one-owner
// discipline orgpush.go follows — and reaches the DB through snapProbeScalar
// below. orgpush.go itself only ever references the snapFamily identifiers, so
// tests/invariant/privacy_test.go's source-level sentinel is untouched.

// snapFamily identifies one snapshot wire family for change detection. The
// values are wire-family names, never table names.
type snapFamily string

const (
	snapFamRoutingSummary     snapFamily = "routing_summary"
	snapFamRoutingDetail      snapFamily = "routing_detail"
	snapFamRoutingDev         snapFamily = "routing_dev"
	snapFamCacheSummary       snapFamily = "cache_summary"
	snapFamSessionCache       snapFamily = "session_cache"
	snapFamSessionCacheEvents snapFamily = "session_cache_events"
	snapFamSessionVerbosity   snapFamily = "session_verbosity"
	snapFamSessionProcess     snapFamily = "session_process"
	snapFamSessionNetwork     snapFamily = "session_network"
	// The process capture budget's org wire (layer O1,
	// processrolluporgrows.go): ONE gated recompute feeding TWO slices (the
	// rollup rows and the per-session stats rows), the benchmark arrangement,
	// probed over the two capture tables.
	snapFamSessionProcessCapture snapFamily = "session_process_capture"
	snapFamProcessSummary        snapFamily = "process_summary"
	snapFamProjectPatterns       snapFamily = "project_patterns"
	snapFamBenchmark             snapFamily = "benchmark"
	snapFamCompressionStats      snapFamily = "compression_stats"
	snapFamCodeintelDev          snapFamily = "codeintel_dev"
	snapFamCodeintelSummary      snapFamily = "codeintel_summary"
	snapFamTerminalRuns          snapFamily = "terminal_runs"
	snapFamTerminalCommands      snapFamily = "terminal_commands"
	snapFamRemoteAuditRows       snapFamily = "remote_audit_rows"
	snapFamTerminalSummary       snapFamily = "terminal_summary"
	snapFamRemoteAuditSummary    snapFamily = "remote_audit_summary"
	snapFamGuardPins             snapFamily = "guard_pins"
	snapFamGuardApprovals        snapFamily = "guard_approvals"
	snapFamLimitGauge            snapFamily = "limit_gauge"
	// The two Lines-of-Code wire families (docs/plans/
	// lines-of-code-tracking-plan-2026-09-07.md §3.4). They share one probe
	// because they read one source family, exactly like the three
	// router_decisions-backed wires above.
	snapFamSessionLOC snapFamily = "session_loc"
	snapFamLOCDays    snapFamily = "loc_days"
	// The session quality score wire (BL2-ORG), windowed on scored_at and
	// probed on MAX(scored_at) in sessionqualitysummary.go.
	snapFamSessionQuality snapFamily = "session_quality"
	// Commit ownership (lane F-PROJ), probed in commitownersummary.go over the
	// two source families its fold reads (commits and AI line changes).
	snapFamCommitOwnership snapFamily = "commit_ownership"
	// The two node session-detail trickle-up families (W2/W3). The task wire
	// is ONE recompute feeding TWO slices (items + transitions), so both share
	// snapFamSessionTasks — the benchmark arrangement, not a second family.
	snapFamSessionTasks       snapFamily = "session_tasks"
	snapFamSessionToolAccount snapFamily = "session_tool_accounts"
	// The per-session hook liveness wire (surface-gap DEC-5), probed on
	// MAX(last_at) in hookactivitysummary.go.
	snapFamSessionHookActivity snapFamily = "session_hook_activity"
	// The Agent Access P4 MCP relay activity aggregate (mcprelaysummary.go).
	// The per-record MCPRelayEvents sibling is a CURSOR wire and is not
	// gated.
	snapFamMCPRelayActivity snapFamily = "mcp_relay_activity"
	// The Agent Access P11 (c) shadow-MCP discovery inventory
	// (mcpinventory.go), probed through the host-bound provider seam.
	snapFamMCPInventory snapFamily = "mcp_inventory"
	// The delivery wire (commit to PR to merge, D-689): ONE recompute feeding
	// TWO slices (day counts + raw-gated PR rows), probed in delivery.go.
	snapFamDelivery snapFamily = "delivery"
	// The sandbox posture aggregate (sandbox plan v2 section 8.4,
	// sandboxposture.go): a recompute over terminal_run, so it shares the
	// terminal activity probe with the other terminal wires.
	snapFamSandboxPosture snapFamily = "sandbox_posture"
	// The sandbox egress refusal counts (audit CG-15, sandboxegress_org.go),
	// a managed-node-only recompute over the node-local refusal audit.
	snapFamSandboxEgressCounts snapFamily = "sandbox_egress_counts"
	// The security pillar wire (security plan 7.4, secorgrows.go): the
	// finding rows and the posture row probe the sec_* tables (the posture
	// also the commit-gate verdicts and the UTC day); the change records
	// (lane SEC-F2A) probe sec_change_records in secchange.go.
	snapFamSecurityFindings      snapFamily = "security_findings"
	snapFamSecurityPosture       snapFamily = "security_posture"
	snapFamSecurityChangeRecords snapFamily = "security_change_records"
)

// snapProbes is the family → probe registry (CLAUDE.md #5: a decision table,
// not a switch ladder). Each probe is a method on *Store declared in the
// family's OWN file, so every source-table name stays with its one owner.
//
// Families sharing a source table share one probe by design — router_decisions
// feeds three wires, cache_events three (the fleet day aggregate, the session
// bucket and the per-event timeline), process_runs/process_events two. They
// stay SEPARATE families with one shared probe rather than one family: each is
// its own independently truncatable slice, and a shared gate entry would let a
// truncation of one keep the others dirty forever.
//
// DELIBERATELY ABSENT: the advisor wire (SelectAdvisorSuggestionRows). It is
// not a SQL recompute at all — it is a snapshot of the injected
// AdvisorOrgProvider, whose inputs span the advisor digest, advisor_state and
// most of the node's substrate. No cheap probe over that surface would be
// honest, and it is one of the two families whose rollup read windows on
// `pushed_at`, so a wrong skip is directly visible on the org dashboard. It
// therefore keeps today's every-tick behaviour. The obs provider tiers are
// absent for the same reason: internal/obs owns those reads.
var snapProbes = map[snapFamily]func(*Store, context.Context) (string, error){
	snapFamRoutingSummary:        (*Store).probeRouterDecisions,
	snapFamRoutingDetail:         (*Store).probeRouterDecisions,
	snapFamRoutingDev:            (*Store).probeRouterDecisions,
	snapFamCacheSummary:          (*Store).probeCacheEvents,
	snapFamSessionCache:          (*Store).probeCacheEvents,
	snapFamSessionCacheEvents:    (*Store).probeCacheEvents,
	snapFamSessionVerbosity:      (*Store).probeSessionVerbositySubstrate,
	snapFamSessionProcess:        (*Store).probeProcessRuns,
	snapFamProcessSummary:        (*Store).probeProcessRuns,
	snapFamSessionNetwork:        (*Store).probeNetworkEvents,
	snapFamSessionProcessCapture: (*Store).probeProcessCapture,
	snapFamProjectPatterns:       (*Store).probeProjectPatterns,
	snapFamBenchmark:             (*Store).probeBenchmarks,
	snapFamCompressionStats:      (*Store).probeCompressionEvents,
	snapFamCodeintelDev:          (*Store).probeCodeintel,
	snapFamCodeintelSummary:      (*Store).probeCodeintel,
	snapFamTerminalRuns:          (*Store).probeTerminalActivity,
	snapFamTerminalCommands:      (*Store).probeTerminalActivity,
	snapFamTerminalSummary:       (*Store).probeTerminalActivity,
	snapFamRemoteAuditRows:       (*Store).probeRemoteAudit,
	snapFamRemoteAuditSummary:    (*Store).probeRemoteAudit,
	snapFamGuardPins:             (*Store).probeGuardPins,
	snapFamGuardApprovals:        (*Store).probeGuardApprovals,
	snapFamLimitGauge:            (*Store).probeLimitSnapshots,
	snapFamSessionLOC:            (*Store).probeFileChanges,
	snapFamLOCDays:               (*Store).probeFileChanges,
	snapFamSessionQuality:        (*Store).probeSessionQuality,
	snapFamCommitOwnership:       (*Store).probeCommitOwnership,
	snapFamSessionTasks:          (*Store).probeTaskFlow,
	snapFamSessionToolAccount:    (*Store).probeToolAccounts,
	snapFamSessionHookActivity:   (*Store).probeHookActivity,
	snapFamMCPRelayActivity:      (*Store).probeMCPRelayRecords,
	snapFamMCPInventory:          (*Store).probeMCPInventory,
	snapFamDelivery:              (*Store).probeDelivery,
	snapFamSandboxPosture:        (*Store).probeTerminalActivity,
	snapFamSandboxEgressCounts:   (*Store).probeSandboxEgressCounts,
	snapFamSecurityFindings:      (*Store).probeSecFindings,
	snapFamSecurityPosture:       (*Store).probeSecPosture,
	snapFamSecurityChangeRecords: (*Store).probeSecChangeRecords,
}

// snapHeldFamilies are the families whose delivered rows the gate remembers
// ACROSS cycles (snapEntry.held), not only within one: the big windowed
// families of the process, cache and line-of-code wires (lane node-cpu-2,
// 2026-12-16). On a busy node each holds thousands of rows, far more than
// one push carries, so every cycle paged through the whole window again:
// the family stayed open, was re-read and re-digested on every push tick
// (15 to 120 s), and re-sent rows the server already held, which on the
// operator's node kept the push select at 12 to 30% of the daemon's CPU.
// With the memory a cycle ships only the rows that changed, closes in one
// page, and the family is read again only when its probe moves (at most
// every snapshot interval) or the freshness floor comes round.
//
// A family belongs here only when no org read windows on its rows'
// pushed_at (the server's receive stamp, refreshed only by a re-send):
// those (the advisor, codeintel, session quality, verbosity, hook activity
// and commit ownership wires) keep today's full re-send per cycle, and so
// do the security wires, whose server retention keeps a finding while its
// pushed_at is recent. Every family here is a per-row upsert on the server
// (orgsnapkeys.go) whose rollups window on the rows' own times.
var snapHeldFamilies = map[snapFamily]bool{
	snapFamSessionProcess:        true,
	snapFamSessionProcessCapture: true,
	snapFamSessionCacheEvents:    true,
	snapFamSessionCache:          true,
	snapFamSessionLOC:            true,
	snapFamLOCDays:               true,
}

// snapHeldMaxAge is how long a held memory is trusted. Past it the next
// cycle re-ships the family in full, which bounds how long a server that
// lost rows (a restore from backup) goes without them. Before the memory a
// closed family re-shipped in full at least every freshness floor (an hour);
// six hours keeps the cost of the full re-ship (one cycle of pages) small
// while the bound stays well inside the org's day-scale windows. A daemon
// restart and a change of enrolment also start a full re-ship.
const snapHeldMaxAge = 6 * time.Hour

// snapHeldMaxRows bounds one family's held memory (about 70 bytes a row).
// A family past it forgets the memory and behaves as before it existed.
const snapHeldMaxRows = 500000

// snapGateDefaultMaxSkipAge is the freshness floor: the longest a clean family
// may go without a recompute. An hour is chosen against the org rollups'
// DAY-scale windows (rollup.DefaultWindowDays is 30, and the narrowest
// selectable window is a day), so a skipped family's `pushed_at` can never age
// out of a dashboard window. At the default 120 s push cadence it still means
// ~29 of every 30 ticks skip.
const snapGateDefaultMaxSkipAge = time.Hour

// snapEntry is one family's gate state.
type snapEntry struct {
	// committed is the fingerprint as of the last SUCCESSFUL push, and
	// committedAt when that push was accepted. A zero committedAt means the
	// family has never been delivered, so it always recomputes.
	committed   string
	committedAt time.Time
	// pending is this tick's fingerprint, promoted by commit(). hasPending is
	// false when the probe failed (nothing trustworthy to record); committable
	// is false when the composed wire was TRUNCATED by the envelope budget and
	// therefore still owes the server its tail.
	pending     string
	hasPending  bool
	committable bool
	// accepted maps each natural key the server has ACCEPTED during the
	// current, not yet closed, delivery cycle to the digest it accepted; open
	// is true while the cycle is open. tick holds what this tick composed (or
	// settled as oversized), promoted into accepted by commit(); seen is this
	// tick's natural keys (a repeat means a key coarser than the server's, and
	// falls back to the digest). ticked/complete record whether this tick
	// recomputed the family and composed every row of it. oversized remembers
	// the rows already reported as larger than the whole budget (bounded).
	accepted  map[string]snapRowKey
	tick      []snapStaged
	seen      map[string]struct{}
	ticked    bool
	complete  bool
	open      bool
	oversized map[snapRowKey]struct{}
	// obs is what the current compose learned about rows larger than the
	// whole budget (met whether or not reported before): kept from the tick's
	// start until the next compose begins, so persistOrgPushOversized can
	// fold it into the persisted report before or after the commit.
	obs snapOversizeObservation
	// rows caches what the family's loader returned on its last real read
	// (snapRows), keyed on the probe fingerprint it was read under (rowsFP)
	// and when (rowsAt). A later recompute whose probe still yields rowsFP
	// reuses it instead of re-running the read: a family that recomputes
	// without its source moving (never delivered yet, a failed push, an open
	// page, a backlog that leaves it no room) costs a probe, not its full
	// aggregate (daemon CPU lane, 2026-12-02). Not committed state: it only
	// ever replaces a read that would have returned the same rows.
	rows   any
	rowsFP string
	rowsAt time.Time
	// tickReadAt is when the rows this tick composed were READ (the cached
	// read's rowsAt, or the fresh read's clock), zero when the family did not
	// go through snapRows. cycleReadAt is the oldest such read among the
	// pages the server accepted in the current open cycle. commit() dates the
	// committed fingerprint from the read rather than from the push, so the
	// freshness floor runs from when the org's copy was read and a reused
	// read can never reach the org more than one floor stale (review finding
	// 4, 2026-12-02).
	tickReadAt  time.Time
	cycleReadAt time.Time
	// held is what the server holds across CYCLES (snapHeldFamilies only):
	// the digest the server accepted for each natural key (hashed, to keep
	// the memory small), kept when a cycle closes instead of dropped, so the
	// next cycle ships only the rows that changed. heldSince is when the
	// memory was started; a memory older than snapHeldMaxAge is dropped at
	// the next recompute, which re-ships the family in full. A complete
	// compose prunes the keys it no longer read (rows that left the window).
	held      map[snapRowKey]snapRowKey
	heldSince time.Time
	// dropped holds this compose's session ids whose rows the org
	// attribution filter took out of the batch after they were staged
	// (authorityorgkey.go): such a row never reached the server, so it is
	// not remembered as held.
	dropped map[string]struct{}
}

// snapTickOversize is one tick's oversized-row observation for a family.
type snapTickOversize struct {
	rows, largest, budget int64
}

// snapRowKey is a digest of one composed row: its wire type and its wire JSON
// (less snapVolatileFields).
type snapRowKey [16]byte

// snapStaged is one row a tick composed: its natural key and digest, and
// the session it belongs to ("" when the row type carries none).
type snapStaged struct {
	id   string
	d    snapRowKey
	sess string
}

// snapMinRoomBytes is the least snapshot room in which a row could still be
// placed: every snapshot row is a JSON object, and the smallest one ("{}")
// is two bytes. Below it no recompute can ship anything, so changed() defers.
const snapMinRoomBytes = 2

// snapOversizedRemembered bounds each family's memory of reported oversized
// rows; past it a row may be reported again, never looped on.
const snapOversizedRemembered = 1024

// snapGate is the per-daemon, in-memory change-detection state. Losing it on
// restart costs exactly one full recompute on the first tick, which is today's
// every-tick behaviour — that is why it is deliberately not persisted (plan:
// "no new state corruption class").
type snapGate struct {
	mu          sync.Mutex
	minInterval time.Duration
	maxSkipAge  time.Duration
	entries     map[snapFamily]*snapEntry
	skipped     map[snapFamily]int64
	recomputes  map[snapFamily]int64
	oversized   map[snapFamily]int64
	// deferred counts recomputes not started because the compose's snapshot
	// budget was already spent (the cursor wires filled the envelope), and
	// reads counts loader runs versus cached reuses (snapRows).
	deferred  map[snapFamily]int64
	rowReads  map[snapFamily]int64
	rowReuses map[snapFamily]int64
	// budget is the running compose's envelope budget (beginCompose), read
	// by changed() to defer a recompute that could not place a single row.
	budget *envelopeBudget
	// audience names who the composes are for (org, user, server and
	// enrolment time, beginCompose). A change drops every family's held
	// memory: a new enrolment, even to the same organization, may be a
	// server that holds none of the rows.
	audience string
	// heldMaxAge is snapHeldMaxAge (a field so a test can shorten it).
	heldMaxAge time.Duration
}

// newSnapGate returns a gate with the freshness floor set and no cadence
// throttle (the push loop installs its own via setMinInterval).
func newSnapGate() *snapGate {
	return &snapGate{
		maxSkipAge: snapGateDefaultMaxSkipAge,
		heldMaxAge: snapHeldMaxAge,
		entries:    map[snapFamily]*snapEntry{},
		skipped:    map[snapFamily]int64{},
		recomputes: map[snapFamily]int64{},
		oversized:  map[snapFamily]int64{},
		deferred:   map[snapFamily]int64{},
		rowReads:   map[snapFamily]int64{},
		rowReuses:  map[snapFamily]int64{},
	}
}

// setMinInterval installs the Lever-2 cadence. A non-positive value disables
// the throttle (every dirty family recomputes on every tick).
func (g *snapGate) setMinInterval(d time.Duration) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if d < 0 {
		d = 0
	}
	g.minInterval = d
}

// effectiveMaxSkipAgeLocked is the freshness floor, never shorter than the
// operator's own cadence — an operator who deliberately sets a slower
// snapshot_interval_seconds than the floor gets what they asked for rather than
// a floor that silently re-forces the fast cadence.
func (g *snapGate) effectiveMaxSkipAgeLocked() time.Duration {
	if g.minInterval > g.maxSkipAge {
		return g.minInterval
	}
	return g.maxSkipAge
}

// entryLocked returns fam's state, creating it on first sight.
func (g *snapGate) entryLocked(fam snapFamily) *snapEntry {
	e := g.entries[fam]
	if e == nil {
		e = &snapEntry{}
		g.entries[fam] = e
	}
	return e
}

// changed reports whether fam's snapshot must be recomputed this tick. See the
// file doc comment for the ordered levers; every uncertain answer is true.
func (g *snapGate) changed(ctx context.Context, s *Store, fam snapFamily, now time.Time) bool {
	if g == nil || s == nil {
		return true
	}
	g.mu.Lock()
	e := g.entryLocked(fam)
	first := e.committedAt.IsZero()
	age := now.Sub(e.committedAt)
	committed := e.committed
	open := e.open
	minInterval := g.minInterval
	maxSkipAge := g.effectiveMaxSkipAgeLocked()
	budget := g.budget
	g.mu.Unlock()

	// Lever 0 — no room. When the compose's snapshot budget is already spent
	// (a backlog whose cursor rows fill the envelope), a recompute could not
	// place one row: fitSnapshot would ship nothing and leave the family
	// dirty, so the next tick would pay the whole read again, for nothing,
	// on every drain cycle. Defer without touching the family's state: it is
	// still owed and recomputes on the first compose with room.
	if budget != nil && budget.remainingSnapshot() < snapMinRoomBytes {
		g.mu.Lock()
		g.deferred[fam]++
		g.mu.Unlock()
		return g.note(fam, false)
	}

	// Lever 1 — freshness floor. Also covers a clock that moved backwards
	// (age < 0): rather than trust a negative age, recompute. An OPEN family
	// (part of its rows accepted, the rest still owed) is treated the same:
	// its next page is due now, whatever the cadence or the probe says.
	overdue := first || open || age < 0 || age >= maxSkipAge

	// Lever 2 — cadence knob. Checked before the probe so a throttled tick
	// costs no SQL at all.
	if !overdue && age < minInterval {
		return g.note(fam, false)
	}
	// Every path below recomputes: this tick's page starts empty, and the
	// family counts as composed completely until fitSnapshot says otherwise.
	g.mu.Lock()
	e = g.entryLocked(fam)
	e.tick, e.seen, e.ticked, e.complete = nil, nil, true, true
	e.obs = snapOversizeObservation{ticked: true, complete: true}
	if e.held != nil && !e.open {
		// A held memory older than its limit (or from a clock that went
		// back) is dropped when a new cycle starts, never mid-cycle: this
		// cycle then re-ships the whole family, which is what heals a
		// server that lost rows the node believes it holds.
		if held := now.Sub(e.heldSince); held < 0 || held >= g.heldMaxAge {
			e.held, e.heldSince = nil, time.Time{}
		}
	}
	g.mu.Unlock()

	probe := snapProbes[fam]
	if probe == nil {
		// Unregistered family: keep today's behaviour exactly.
		return g.note(fam, true)
	}
	fp, err := probe(s, ctx)
	if err != nil {
		// Fail toward recompute, and record nothing to commit so the family
		// stays dirty until a probe succeeds. A complete compose still closes
		// the paging cycle (commit), so the next tick ships the family again.
		return g.note(fam, true)
	}
	if !overdue && fp == committed {
		// Not recomputed after all: this compose learned nothing about the
		// family, so it must not count as a (complete) look at its rows.
		g.mu.Lock()
		e = g.entryLocked(fam)
		e.ticked, e.complete, e.obs = false, false, snapOversizeObservation{}
		g.mu.Unlock()
		return g.note(fam, false)
	}
	g.mu.Lock()
	e = g.entryLocked(fam)
	e.pending, e.hasPending, e.committable = fp, true, true
	g.mu.Unlock()
	return g.note(fam, true)
}

// note records the decision in the counters and returns it.
func (g *snapGate) note(fam snapFamily, recompute bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if recompute {
		g.recomputes[fam]++
	} else {
		g.skipped[fam]++
	}
	return recompute
}

// recomputed records how a recomputed family actually composed. complete=false
// means the envelope budget truncated it, so the family keeps owing the server
// its tail and must NOT be committed.
func (g *snapGate) recomputed(fam snapFamily, complete bool) {
	if g == nil || complete {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.entryLocked(fam)
	e.committable, e.complete, e.obs.complete = false, false, false
}

// commit promotes every committable pending fingerprint. Called only after the
// server has accepted the batch (or when there was nothing to send).
//
// A family that composed COMPLETELY closes its cycle and drops its accepted
// state, and commits its fingerprint when the probe produced one (a failing
// probe closes the cycle without a commit, so the family recomputes and ships
// again next tick: fail-open). One that did not records what this tick shipped
// as accepted and stays open, so the next tick ships the next page.
func (g *snapGate) commit(now time.Time) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for fam, e := range g.entries {
		// readAt is when the oldest rows the server now holds for this cycle
		// were read: this tick's read, or an earlier page's when the cycle
		// was already open. Zero for a family read outside snapRows, whose
		// rows were read in this compose (now, for the floor's purposes).
		readAt := e.tickReadAt
		if e.open && !e.cycleReadAt.IsZero() && (readAt.IsZero() || e.cycleReadAt.Before(readAt)) {
			readAt = e.cycleReadAt
		}
		if e.hasPending && e.committable {
			// The freshness floor runs from the read, not the push: a cached
			// read reused across failed pushes is as old as its read, so the
			// next floor-forced recompute comes one floor after THAT, and the
			// org's copy is never more than one floor stale.
			at := now
			if !readAt.IsZero() && readAt.Before(now) {
				at = readAt
			}
			e.committed, e.committedAt = e.pending, at
		}
		if snapHeldFamilies[fam] && (len(e.tick) > 0 || (e.ticked && e.complete)) {
			e.holdLocked(now)
		}
		switch {
		case e.ticked && e.complete:
			e.accepted, e.open = nil, false
			e.cycleReadAt = time.Time{}
			// The delivered family's cached read is spent: the next recompute
			// either sees a moved probe or is floor-forced, and either way
			// must read again. Dropping it here makes that structural.
			e.rows, e.rowsFP, e.rowsAt = nil, "", time.Time{}
		case len(e.tick) > 0:
			if e.accepted == nil {
				e.accepted = make(map[string]snapRowKey, len(e.tick))
			}
			for _, r := range e.tick {
				e.accepted[r.id] = r.d
			}
			e.open = true
			e.cycleReadAt = readAt
		case e.ticked && e.rows != nil && snapHeldFamilies[fam]:
			// Read, but starved: the families composed before it took this
			// tick's room and none of its rows fitted. The read is its
			// cycle's all the same, so the cycle opens with nothing accepted
			// and the next tick pages from the read (cachedRows) instead of
			// reading the same window again, which a busy node's moving
			// probe would otherwise force on every tick (lane node-cpu-2).
			e.open = true
			e.cycleReadAt = readAt
		}
		// Clear the per-tick state either way: a fingerprint that was not
		// committable this cycle must not be promoted by a later commit. The
		// oversize observation (obs) stays until the next compose starts, so
		// the report can be persisted before or after the commit.
		e.pending, e.hasPending, e.committable = "", false, false
		e.tick, e.seen, e.ticked, e.complete = nil, nil, false, false
		e.tickReadAt = time.Time{}
		e.dropped = nil
	}
}

// holdLocked records what this tick delivered in the family's held memory:
// every staged row the server accepted (a row whose session the attribution
// filter dropped never reached it), and, when the tick composed the family
// completely, forgets the keys the tick no longer read. Caller holds g.mu.
func (e *snapEntry) holdLocked(now time.Time) {
	if e.held == nil {
		e.held, e.heldSince = map[snapRowKey]snapRowKey{}, now
	}
	for _, r := range e.tick {
		if _, gone := e.dropped[r.sess]; gone && r.sess != "" {
			continue
		}
		e.held[snapHeldKey(r.id)] = r.d
	}
	if e.ticked && e.complete {
		keep := e.seenHashed()
		for k := range e.held {
			if _, ok := keep[k]; !ok {
				delete(e.held, k)
			}
		}
	}
	if len(e.held) > snapHeldMaxRows {
		// Past the bound the memory costs more than it saves: forget it
		// and behave as before it existed (the cycle re-ships in full).
		e.held, e.heldSince = nil, time.Time{}
	}
}

// seenHashed returns the tick's natural keys as held keys.
func (e *snapEntry) seenHashed() map[snapRowKey]struct{} {
	out := make(map[snapRowKey]struct{}, len(e.seen))
	for id := range e.seen {
		out[snapHeldKey(id)] = struct{}{}
	}
	return out
}

// snapHeldKey is the held memory's key for a natural key.
func snapHeldKey(id string) snapRowKey {
	sum := sha256.Sum256([]byte(id))
	var k snapRowKey
	copy(k[:], sum[:])
	return k
}

// dropSession records that the org attribution filter took sess's rows out
// of the composed batch, so commit does not remember them as held.
func (g *snapGate) dropSession(sess string) {
	if g == nil || sess == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for fam, e := range g.entries {
		if !snapHeldFamilies[fam] {
			continue
		}
		if e.dropped == nil {
			e.dropped = map[string]struct{}{}
		}
		e.dropped[sess] = struct{}{}
	}
}

// beginCompose discards every family's per-tick state at the start of a
// compose, so a tick whose push failed (no commit) can never have its staged
// rows or fingerprint promoted by a LATER push that did not carry them.
func (g *snapGate) beginCompose(budget *envelopeBudget) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.budget = budget
	for _, e := range g.entries {
		e.pending, e.hasPending, e.committable = "", false, false
		e.tick, e.seen, e.ticked, e.complete = nil, nil, false, false
		e.obs = snapOversizeObservation{}
		e.tickReadAt = time.Time{}
		e.dropped = nil
	}
}

// useAudience names who the next compose is for. When it differs from the
// last compose's, every family's held memory is dropped (snapEntry.held): a
// new enrolment, even to the same organization, may be a server that holds
// none of the rows. So is every cached read (snapEntry.rows): the audience
// carries the share and scope options a read was filtered under, and a read
// taken under other options must never be reused.
func (g *snapGate) useAudience(audience string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if audience == g.audience {
		return
	}
	g.audience = audience
	for _, e := range g.entries {
		e.held, e.heldSince = nil, time.Time{}
		e.rows, e.rowsFP, e.rowsAt = nil, "", time.Time{}
	}
}

// endCompose forgets the compose's budget, so a probe outside a compose (a
// test, a later caller) is never deferred against a stale one.
func (g *snapGate) endCompose() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.budget = nil
	g.mu.Unlock()
}

// cachedRows returns fam's cached loader result when the family's pending
// fingerprint for this tick (set by changed) is the one the cache was read
// under and the cache is younger than the freshness floor, so a floor-forced
// recompute always reads again.
//
// A family in snapHeldFamilies whose delivery cycle is open reuses the read
// the cycle is paging even when its probe has moved since: on a busy node the
// probe moves on every tick, and re-reading a window larger than the push
// budget on every page was the push's largest cost (lane node-cpu-2). The
// tick then commits the fingerprint that read was taken under, not the new
// one, so the change the probe saw is still owed: the next cycle reads again
// and, with the held memory, ships just what changed.
func (g *snapGate) cachedRows(fam snapFamily, now time.Time) (any, bool) {
	if g == nil {
		return nil, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.entryLocked(fam)
	if !e.hasPending || e.rows == nil {
		return nil, false
	}
	paging := e.rowsFP != e.pending && snapHeldFamilies[fam] && e.open
	if e.rowsFP != e.pending && !paging {
		return nil, false
	}
	if age := now.Sub(e.rowsAt); age < 0 || age >= g.effectiveMaxSkipAgeLocked() {
		return nil, false
	}
	if paging {
		e.pending = e.rowsFP
	}
	g.rowReuses[fam]++
	e.tickReadAt = e.rowsAt
	return e.rows, true
}

// storeRows records a loader result under this tick's pending fingerprint,
// or drops the cache when the probe gave none (a failed probe is never a
// key to reuse under).
func (g *snapGate) storeRows(fam snapFamily, rows any, now time.Time) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.entryLocked(fam)
	g.rowReads[fam]++
	e.tickReadAt = now
	if !e.hasPending {
		e.rows, e.rowsFP, e.rowsAt = nil, "", time.Time{}
		return
	}
	e.rows, e.rowsFP, e.rowsAt = rows, e.pending, now
}

// rowCounters returns copies of the loader-read, cached-reuse and deferred
// tallies, keyed by family.
func (g *snapGate) rowCounters() (reads, reuses, deferred map[string]int64) {
	reads, reuses, deferred = map[string]int64{}, map[string]int64{}, map[string]int64{}
	if g == nil {
		return reads, reuses, deferred
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for fam, n := range g.rowReads {
		reads[string(fam)] = n
	}
	for fam, n := range g.rowReuses {
		reuses[string(fam)] = n
	}
	for fam, n := range g.deferred {
		deferred[string(fam)] = n
	}
	return reads, reuses, deferred
}

// snapRows is the read of a family snapChanged just told to recompute: the
// rows load returned on the family's last read when its probe has not moved
// since (and the read is younger than the freshness floor), else load's. The
// caller gets its own copy of the slice, so stamping identity onto it never
// writes into the cache. Use it for an aggregate whose read is expensive;
// the shape stays `if s.snapChanged(...) { rows, err := snapRows(...) }`.
func snapRows[T any](ctx context.Context, s *Store, fam snapFamily, load func(context.Context) ([]T, error)) ([]T, error) {
	return snapRowsAt(ctx, s, fam, load, time.Now().UTC())
}

// snapRowsAt is snapRows at an explicit clock (tests).
func snapRowsAt[T any](ctx context.Context, s *Store, fam snapFamily, load func(context.Context) ([]T, error), now time.Time) ([]T, error) {
	if v, ok := s.snap.cachedRows(fam, now); ok {
		if rows, ok := v.([]T); ok {
			return cloneSnapRows(rows), nil
		}
	}
	rows, err := load(ctx)
	if err != nil {
		return nil, err
	}
	s.snap.storeRows(fam, cloneSnapRows(rows), now)
	return rows, nil
}

// cloneSnapRows copies a row slice DEEPLY, keeping nil as nil and empty as
// empty (at every level) so a cached read marshals exactly like a fresh one.
// Deep, because callers do not only stamp top-level fields: StripSecurityRaw
// zeroes raw-tagged fields inside nested slices (a posture row's []struct
// counts) and normalizers may rewrite nested slices in place, and a shallow
// copy shares those backing arrays with the cache (review finding 6,
// 2026-12-02). A row type with no reference-typed field anywhere takes the
// plain copy.
func cloneSnapRows[T any](rows []T) []T {
	if rows == nil {
		return nil
	}
	out := append(make([]T, 0, len(rows)), rows...)
	if !snapTypeHasRefs(reflect.TypeFor[T]()) {
		return out
	}
	for i := range out {
		v := reflect.ValueOf(&out[i]).Elem()
		v.Set(deepCopySnapValue(v))
	}
	return out
}

// snapRefTypes memoizes snapTypeHasRefs per type.
var snapRefTypes sync.Map // reflect.Type -> bool

// snapTypeHasRefs reports whether a value of t can share memory with a copy
// of itself: it is, or contains, a slice, map, pointer or interface.
func snapTypeHasRefs(t reflect.Type) bool {
	if v, ok := snapRefTypes.Load(t); ok {
		return v.(bool)
	}
	has := snapTypeHasRefsWalk(t, map[reflect.Type]bool{})
	snapRefTypes.Store(t, has)
	return has
}

func snapTypeHasRefsWalk(t reflect.Type, seen map[reflect.Type]bool) bool {
	if seen[t] {
		return false
	}
	seen[t] = true
	switch t.Kind() {
	case reflect.Slice, reflect.Map, reflect.Pointer, reflect.Interface:
		return true
	case reflect.Array:
		return snapTypeHasRefsWalk(t.Elem(), seen)
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			if snapTypeHasRefsWalk(t.Field(i).Type, seen) {
				return true
			}
		}
	}
	return false
}

// deepCopySnapValue returns a copy of v sharing no slice, map or pointer
// target with it. Unexported struct fields cannot be set through reflection
// and keep the struct copy's value (wire rows have none; time.Time's are
// immutable). nil stays nil and empty stays empty.
func deepCopySnapValue(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(deepCopySnapValue(v.Index(i)))
		}
		return out
	case reflect.Array:
		out := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(deepCopySnapValue(v.Index(i)))
		}
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		iter := v.MapRange()
		for iter.Next() {
			out.SetMapIndex(iter.Key(), deepCopySnapValue(iter.Value()))
		}
		return out
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type().Elem())
		out.Elem().Set(deepCopySnapValue(v.Elem()))
		return out
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(deepCopySnapValue(v.Elem()))
		return out
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		out.Set(v)
		for i := 0; i < v.NumField(); i++ {
			if f := out.Field(i); f.CanSet() {
				f.Set(deepCopySnapValue(v.Field(i)))
			}
		}
		return out
	}
	return v
}

// resolve returns the row's paging identity for this tick and whether the
// server already holds exactly this digest for it. A natural key seen twice
// in one tick is coarser than the server's (two server rows): with mark, the
// repeat falls back to key plus digest, which can only cost a re-send, never a
// skip. Without mark (a scan's pre-check) it only looks.
func (g *snapGate) resolve(fam snapFamily, id string, d snapRowKey, mark bool) (string, bool) {
	if g == nil {
		return id, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.entryLocked(fam)
	if mark {
		if e.seen == nil {
			e.seen = map[string]struct{}{}
		}
		if _, dup := e.seen[id]; dup {
			id += "\x00#" + hex.EncodeToString(d[:])
		}
		e.seen[id] = struct{}{}
	}
	if got, ok := e.accepted[id]; ok && got == d {
		return id, true
	}
	if e.held != nil {
		if got, ok := e.held[snapHeldKey(id)]; ok && got == d {
			return id, true
		}
	}
	return id, false
}

// stage records a row this tick composed for fam.
func (g *snapGate) stage(fam snapFamily, id string, d snapRowKey, sess string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.entryLocked(fam)
	e.tick = append(e.tick, snapStaged{id: id, d: d, sess: sess})
}

// oversize settles a row that is larger than the whole snapshot budget (it can
// never ship; stage is false when the row is already settled in the open
// cycle), records it in this tick's observation (every time it is met, which
// is what keeps the persisted report for org status and doctor current), and
// warns the first time this process sees it.
func (g *snapGate) oversize(fam snapFamily, id string, k snapRowKey, rowBytes, limit int64, stage bool) {
	report := true
	if g != nil {
		g.mu.Lock()
		e := g.entryLocked(fam)
		if stage {
			// Settled, never shipped: there is no session to drop it for.
			e.tick = append(e.tick, snapStaged{id: id, d: k})
		}
		e.obs.rows++
		e.obs.largest = max(e.obs.largest, rowBytes)
		e.obs.budget = limit
		if _, seen := e.oversized[k]; seen {
			report = false
		} else {
			if e.oversized == nil || len(e.oversized) >= snapOversizedRemembered {
				e.oversized = map[snapRowKey]struct{}{}
			}
			e.oversized[k] = struct{}{}
			g.oversized[fam]++
		}
		g.mu.Unlock()
	}
	if report {
		slog.Default().Warn("org push: a snapshot row is larger than the whole snapshot budget and cannot ship; skipped",
			"family", string(fam), "row_bytes", rowBytes, "snapshot_budget_bytes", limit,
			"hint", "raise [org_client] max_push_bytes to ship it")
	}
}

// counters returns copies of the skip / recompute tallies, keyed by family.
func (g *snapGate) counters() (skipped, recomputed map[string]int64) {
	skipped, recomputed = map[string]int64{}, map[string]int64{}
	if g == nil {
		return skipped, recomputed
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for fam, n := range g.skipped {
		skipped[string(fam)] = n
	}
	for fam, n := range g.recomputes {
		recomputed[string(fam)] = n
	}
	return skipped, recomputed
}

// oversizedCounts returns a copy of the per-family oversized-row tallies.
func (g *snapGate) oversizedCounts() map[string]int64 {
	out := map[string]int64{}
	if g == nil {
		return out
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for fam, n := range g.oversized {
		out[string(fam)] = n
	}
	return out
}

// snapOversizeObservation is what one compose learned about a family's
// oversized rows: whether it recomputed the family at all, whether it looked
// at every row (complete), and what it met.
type snapOversizeObservation struct {
	ticked, complete bool
	// cut marks an envelope section or cursor row that was shortened (or a
	// cursor row skipped) to fit the envelope, as opposed to a snapshot row
	// that cannot ship at all (orgpushsections.go).
	cut bool
	snapTickOversize
}

// oversizeObservations returns this compose's per-family observations.
func (g *snapGate) oversizeObservations() map[snapFamily]snapOversizeObservation {
	out := map[snapFamily]snapOversizeObservation{}
	if g == nil {
		return out
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for fam, e := range g.entries {
		out[fam] = e.obs
	}
	return out
}

// snapRowState is one composed row as paging sees it.
type snapRowState struct {
	// id is the row's natural key (snapNaturalKeys), or its digest for a type
	// without one.
	id    string
	key   snapRowKey
	bytes int64
	// ok is false when the row could not be marshalled; such a row is never
	// staged or skipped (jsonSize's historical zero-cost treatment).
	ok bool
	// sess is the row's SessionID field, "" when its type has none.
	sess string
}

// snapRow marshals one row once for its budget size, and derives its paging
// digest and natural key.
func snapRow[T any](row T) snapRowState { return snapRowValue(reflect.ValueOf(row)) }

// snapRowValue is snapRow over a reflected row value.
func snapRowValue(rv reflect.Value) snapRowState {
	raw, err := json.Marshal(rv.Interface())
	if err != nil {
		return snapRowState{}
	}
	t := rv.Type()
	tag := t.String()
	digestOf := raw
	if volatile := snapVolatileFields[t]; len(volatile) > 0 && rv.Kind() == reflect.Struct {
		cp := reflect.New(t).Elem()
		cp.Set(rv)
		for _, f := range volatile {
			cp.FieldByName(f).SetZero()
		}
		if digestOf, err = json.Marshal(cp.Interface()); err != nil {
			return snapRowState{}
		}
	}
	h := sha256.New()
	_, _ = h.Write([]byte(tag))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(digestOf)
	var k snapRowKey
	copy(k[:], h.Sum(nil))
	id := tag + "\x00#" + hex.EncodeToString(k[:])
	if fields := snapNaturalKeys[t]; len(fields) > 0 && rv.Kind() == reflect.Struct {
		var b strings.Builder
		b.WriteString(tag)
		for _, f := range fields {
			b.WriteByte(0)
			b.WriteString(snapKeyPart(rv.FieldByName(f)))
		}
		id = b.String()
	}
	st := snapRowState{id: id, key: k, bytes: int64(len(raw)), ok: true}
	if rv.Kind() == reflect.Struct {
		if f := rv.FieldByName("SessionID"); f.IsValid() && f.Kind() == reflect.String {
			st.sess = f.String()
		}
	}
	return st
}

// snapKeyPart renders one natural-key field. Key fields are strings, integers
// and booleans; anything else falls back to its JSON.
func snapKeyPart(v reflect.Value) string {
	switch v.Kind() {
	case reflect.String:
		return v.String()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(v.Int(), 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(v.Uint(), 10)
	case reflect.Bool:
		return strconv.FormatBool(v.Bool())
	default:
		raw, _ := json.Marshal(v.Interface())
		return string(raw)
	}
}

// fitSnapshot is fitRows plus the Track R2 gate bookkeeping and snapshot
// PAGING (see the file comment): it skips rows the server already accepted in
// this family's open cycle, settles (and reports) rows that can never fit,
// ships the next undelivered rows that fit the remaining snapshot budget,
// stages them for commit, and records whether the family composed COMPLETELY
// so a truncated one stays dirty. Every gated snapshot wire goes through this
// instead of bare fitRows; the ungated ones (the advisor and obs provider
// tiers) keep using fitRows directly.
//
// Rows are still taken in the owning SELECT's order and the page stops at the
// first owed row that does not fit, so the priority each wire's ORDER BY
// expresses (most-recent-first for the windowed wires) is unchanged.
func fitSnapshot[T any](s *Store, b *envelopeBudget, fam snapFamily, rows []T) []T {
	var kept []T
	complete, skipped := true, false
	for i := range rows {
		st := snapRow(rows[i])
		if !st.ok {
			kept = append(kept, rows[i])
			continue
		}
		id, settled := s.snap.resolve(fam, st.id, st.key, true)
		if st.bytes > b.snapshotLimit {
			// Observed on every compose that meets it, settled or not.
			s.snap.oversize(fam, id, st.key, st.bytes, b.snapshotLimit, !settled)
			skipped = true
			continue
		}
		if settled {
			skipped = true
			continue
		}
		if b.est+st.bytes > b.snapshotLimit {
			complete = false
			break
		}
		b.est += st.bytes
		kept = append(kept, rows[i])
		s.snap.stage(fam, id, st.key, st.sess)
	}
	s.snap.recomputed(fam, complete)
	if complete && !skipped {
		// The common case keeps the caller's slice exactly as before.
		return rows
	}
	return kept
}

// snapSkipRow is fitSnapshot's per-row skip rule for a selector that bounds
// its own scan (the network events wire): true when the row is already
// delivered in fam's open cycle, or can never fit and has just been settled
// and reported. Such a row must not count against the scan's byte ceiling, or
// the scan would stop at the same place on every tick.
//
// It only looks (no tick bookkeeping), so fitSnapshot's own pass over the rows
// the scan kept resolves each of them exactly once.
func snapSkipRow[T any](s *Store, b *envelopeBudget, fam snapFamily, row T) bool {
	st := snapRow(row)
	if !st.ok {
		return false
	}
	id, settled := s.snap.resolve(fam, st.id, st.key, false)
	if st.bytes > b.snapshotLimit {
		s.snap.oversize(fam, id, st.key, st.bytes, b.snapshotLimit, !settled)
		return true
	}
	return settled
}

// snapChanged is the ONE call orgpush.go makes per snapshot family.
func (s *Store) snapChanged(ctx context.Context, fam snapFamily) bool {
	return s.snap.changed(ctx, s, fam, time.Now().UTC())
}

// SetOrgSnapshotInterval installs the [org_client] snapshot_interval_seconds
// cadence: no snapshot wire family recomputes more often than this, even when
// its source data changed. The CURSOR wires (sessions/actions/api_turns/
// token_usage/guard_events/otel_content) are unaffected and keep every tick.
//
// The push loop owns this value (internal/orgclient computes it from its own
// config, defaulting to a multiple of push_interval_seconds); the store only
// applies it. A non-positive duration disables the throttle.
func (s *Store) SetOrgSnapshotInterval(d time.Duration) { s.snap.setMinInterval(d) }

// CommitPushedSnapshots marks every snapshot family composed by the last
// SelectUnpushedSince as delivered. orgclient calls it once the org server has
// accepted the batch (and on the empty-batch path, where there is nothing to
// deliver); a failed push must NOT call it, so the next tick recomposes.
//
// The AgentConfigState change digest (agentconfigorg.go) follows the same
// commit-on-success rule and is promoted here too, as is the AI tool
// configuration inventory digest (agentconfiginventory.go).
func (s *Store) CommitPushedSnapshots() {
	s.snap.commit(time.Now().UTC())
	s.commitAgentConfigDigest()
	s.commitComponentPostureDigest()
	s.commitSettingsSnapshotDigest()
	s.commitAgentConfigInventory()
}

// snapProbeScalar runs a probe query that yields exactly ONE text column and
// returns it as the family's fingerprint. Probes build that column with SQL
// string concatenation so this helper needs no reflection and no per-family
// scan shape — see any probe* method for the pattern.
//
// The query text (and therefore every table name) is supplied by the family's
// own file; this helper deliberately holds none.
func (s *Store) snapProbeScalar(ctx context.Context, query string, args ...any) (string, error) {
	var fp sql.NullString
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&fp); err != nil {
		return "", err
	}
	return fp.String, nil
}
