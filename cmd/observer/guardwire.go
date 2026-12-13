package main

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/gitalias"
	"github.com/marmutapp/superbased-observer/internal/govern"
	"github.com/marmutapp/superbased-observer/internal/guard"
	"github.com/marmutapp/superbased-observer/internal/guard/notify"
	"github.com/marmutapp/superbased-observer/internal/ledgerofrecord"
	"github.com/marmutapp/superbased-observer/internal/orgbudget"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// Daemon-wide guard sharing (guard spec §8 / G9). `observer start`
// assembles the proxy and the watcher through separate build
// functions, each with its own Store handle over the same SQLite
// file — but the guard layer's TAINT STATE must be daemon-wide: the
// proxy's §8.4 injection heuristics mark Imperative taint that the
// watcher ingest seam's T-501 consumes. processGuards therefore keys
// ONE Guard per (process, observer.db): the first composition site to
// ask constructs it (with its store backing the approval lookup and
// the policy-state log — equivalent through either handle, same DB),
// and every later site receives the same instance. The cachetrack
// single-engine precedent, adapted for the two-store assembly.
//
// Hook processes remain separate Guards by design (short-lived
// subprocesses — documented in internal/guard/hook.go).
var processGuards = struct {
	mu sync.Mutex
	m  map[string]*guard.Guard
}{m: map[string]*guard.Guard{}}

// acquireProcessGuard returns the per-(process, db-path) shared Guard,
// constructing it on first call. Returns nil when the guard is
// disabled/off or construction failed (WARN-and-continue — the
// daemon never refuses to run over a guard problem). Failed
// constructions are not cached, so a later caller retries.
func acquireProcessGuard(ctx context.Context, cfg config.Config, st *store.Store, logger *slog.Logger) *guard.Guard {
	if !cfg.Guard.Enabled || cfg.Guard.Mode == "off" {
		return nil
	}
	key := cfg.Observer.DBPath
	processGuards.mu.Lock()
	defer processGuards.mu.Unlock()
	if g, ok := processGuards.m[key]; ok {
		return g
	}
	g := buildGuardForStore(ctx, cfg, st, logger)
	if g != nil {
		processGuards.m[key] = g
	}
	return g
}

// budgetWindowStarts computes both units over the calendars sealed into the
// same immutable guard snapshot as the numeric cap.
func budgetWindowStarts(now time.Time, calendars guard.BudgetCalendars) (dayStart, weekStart, monthStart time.Time) {
	return orgbudget.CalendarWindowStarts(now, orgbudget.Zone(calendars.DailyTimezone), orgbudget.Zone(calendars.MonthlyTimezone))
}

// budgetLedgerTie is what the org budget composition boundary
// (orgBudgetHandle.apply) last published for one guard: the enrollment binding
// of the composed body, the push cadence its cross-machine baseline's freshness
// window came from (orgbudget.BaselineMaxAge), and when it composed a verified
// body (zero when it had none). The guard's budget lookup judges the gateway
// figures on the same cadence and ties them to that composition (review D2),
// because the baseline beside them had the gateway-routed turns taken out.
type budgetLedgerTie struct {
	binding      string
	pushInterval time.Duration
	composedAt   time.Time
}

// processBudgetLedgerTies holds the last budgetLedgerTie per guard: one
// writer (orgBudgetHandle.apply), one reader (budgetGatewayLedger).
var processBudgetLedgerTies sync.Map // *guard.Guard -> budgetLedgerTie

// publishBudgetLedgerTie records the composition boundary's tie for g. A nil
// guard (the CLI's own recomposition) records nothing.
func publishBudgetLedgerTie(g *guard.Guard, tie budgetLedgerTie) {
	if g == nil {
		return
	}
	processBudgetLedgerTies.Store(g, tie)
}

// budgetLedgerTieFor returns the last tie published for g.
func budgetLedgerTieFor(g *guard.Guard) (budgetLedgerTie, bool) {
	if g == nil {
		return budgetLedgerTie{}, false
	}
	v, ok := processBudgetLedgerTies.Load(g)
	if !ok {
		return budgetLedgerTie{}, false
	}
	tie, ok := v.(budgetLedgerTie)
	return tie, ok
}

// budgetGatewayLedger reads the one-ledger inputs of one budget lookup
// (W2-LEDGER, gap row A23): the gateway figures of the node's persisted signed
// body when that body belongs to binding, the enrollment epoch the guard's
// composed engine, and so its cross-machine baseline, was published for.
//
// MANAGED OR NOT (review D1). This node advertises the ledger capability on
// every org-client fetch, so the server takes the other machines'
// gateway-routed turns out of every cap baseline it serves; every lookup that
// adds that baseline (the managed hard admission, the soft and report
// admission, the watcher lane, BudgetWindowSpendNow, an individual node) must
// therefore add the gateway figure back. Reading it only on a managed hard
// admission left the others comparing a stripped baseline with nothing added.
//
// A figure dated before its window's start (the previous calendar day or
// month) is dropped. The figure's max age is GatewayFigureMaxAge of the push
// cadence the baseline's window came from, and BaselineAt ties it to the
// composition that published that baseline (review D2). An empty binding (no
// enrollment) reads nothing.
func budgetGatewayLedger(ctx context.Context, st *store.Store, g *guard.Guard, binding string, dayStart, monthStart time.Time) (guard.BudgetGatewayLedger, error) {
	if binding == "" {
		return guard.BudgetGatewayLedger{}, nil
	}
	figs, err := orgclient.GatewayLedgerFigures(ctx, st, binding)
	if err != nil {
		return guard.BudgetGatewayLedger{}, err
	}
	figs = figs.Within(dayStart, monthStart)
	if !figs.Any() {
		return guard.BudgetGatewayLedger{}, nil
	}
	out := guard.BudgetGatewayLedger{Figures: figs, MaxAge: ledgerofrecord.GatewayFigureMaxAge(0)}
	if tie, ok := budgetLedgerTieFor(g); ok && tie.binding == binding {
		out.MaxAge = ledgerofrecord.GatewayFigureMaxAge(tie.pushInterval)
		out.BaselineAt = tie.composedAt
	}
	return out, nil
}

// withGatewaySplit fills a lookup's one-ledger inputs with the
// gateway-recorded part of the read (store.GuardBudgetGatewaySplit).
func withGatewaySplit(l guard.BudgetGatewayLedger, s store.GuardBudgetGatewaySplit) guard.BudgetGatewayLedger {
	if !l.Figures.Any() {
		return guard.BudgetGatewayLedger{}
	}
	l.DailyUSD, l.MonthlyUSD = s.DailyUSD, s.MonthlyUSD
	l.DailyTokens, l.MonthlyTokens = s.DailyTokens, s.MonthlyTokens
	l.DailyAfterUSD, l.MonthlyAfterUSD = s.DailyAfterUSD, s.MonthlyAfterUSD
	l.DailyAfterTokens, l.MonthlyAfterTokens = s.DailyAfterTokens, s.MonthlyAfterTokens
	return l
}

// lookupProcessGuard returns the already-constructed per-(process, db-path)
// Guard WITHOUT building one, or nil when none exists (the guard is off, or
// no composition site has asked yet).
//
// It exists so a later wiring step — the org budget boundary, which runs after
// buildProxy has already composed the shared Guard — can reach that ONE
// instance without opening a second Store handle just to satisfy
// acquireProcessGuard's constructor. Constructing here instead would create
// exactly the second guard the processGuards map exists to prevent.
func lookupProcessGuard(dbPath string) *guard.Guard {
	processGuards.mu.Lock()
	defer processGuards.mu.Unlock()
	return processGuards.m[dbPath]
}

// nodeGuardPolicyInputs is the ONE source of the org-policy inputs a node
// guard is built from: the enrolment key pin the cached org bundle must be
// signed under (from guard_policy_state) and the tenancy lookup (the
// org's SIGNED enrolment grant). The daemon (buildGuardForStore) and the
// hook's failure-posture fallback (hookFallbackGateEnforcement) both call
// it, so the bundle is verified identically in both and their gate
// postures cannot drift. A nil store gives no pin (self-contained
// signature check only) and no tenancy (unresolved, read as managed).
//
// bundleExpected (T-864 gap 1) reports that the store recorded an accepted
// org bundle (the fetched-bundle row orgclient.FetchPolicyBundle writes), so
// a missing bundle file is a deletion, not "nothing published".
func nodeGuardPolicyInputs(ctx context.Context, st *store.Store, logger *slog.Logger) (pin string, managed func() bool, bundleExpected bool) {
	if st == nil {
		return "", nil, false
	}
	if states, serr := st.LatestGuardPolicyStates(ctx); serr == nil {
		pinOrg := ""
		accepted := map[string]bool{}
		for _, ps := range states {
			if ps.Layer != "org" {
				continue
			}
			switch {
			case strings.HasSuffix(ps.Path, orgclient.PolicyKeyPinSuffix):
				pin = ps.ContentHash
				pinOrg = strings.TrimSuffix(ps.Path, orgclient.PolicyKeyPinSuffix)
			case orgclient.IsPolicyBundleStatePath(ps.Path) && ps.Version != "":
				accepted[orgclient.PolicyBundleStateOrg(ps.Path)] = true
			}
		}
		// Only a bundle accepted from the org this node's pin belongs to:
		// a node re-enrolled with an org that has not published yet must
		// not read the old org's acceptance as "a bundle was deleted".
		bundleExpected = pinOrg != "" && accepted[pinOrg]
	} else if logger != nil {
		logger.Warn("guard: org policy key pin unavailable; bundle loads with self-contained verification only", "err", serr)
	}
	return pin, managedTenancyLookup(st), bundleExpected
}

// buildGuardForStore constructs the guard composition layer wired to
// one store handle: policy layers via guard.New, the §14.4
// policy-change log callback, and the §6.3 approval lookup. Every
// failure path is WARN-and-continue (the Q2 fail-open philosophy
// applied at composition).
func buildGuardForStore(ctx context.Context, cfg config.Config, st *store.Store, logger *slog.Logger) *guard.Guard {
	home, err := os.UserHomeDir()
	if err != nil {
		logger.Warn("guard: home dir unavailable; ~-anchored policy paths degrade", "err", err)
	}
	roots, err := st.ProjectRoots(ctx)
	if err != nil {
		logger.Warn("guard: project roots unavailable; cross-project rule R-151 inert this run", "err", err)
	}
	// §14.2 org policy key pin: the daemon path supplies the enrolment
	// pin so the org bundle loader requires the cached envelope's key
	// to match it (hook processes skip the pin read — §6.4 latency;
	// they still verify the envelope's own signature). One indexed
	// read at construction; a read failure degrades to the
	// self-contained check, never blocks the daemon.
	orgKeyPin, managedTenancy, bundleExpected := nodeGuardPolicyInputs(ctx, st, logger)
	g, err := guard.New(guard.Options{
		Config:            cfg.Guard,
		Home:              home,
		KnownProjectRoots: roots,
		// The security pillar's rule pack (security pillar plan section
		// 4.7 item 1), composed for the children active in this daemon.
		PackRules:         securityRulesWithSwitches(cfg.Security, securityPackRules(componentSnapshotForConfig(cfg).ModuleActive, logger)),
		Notifier:          notify.NewDesktop(),
		OrgKeyPinHash:     orgKeyPin,
		OrgBundleExpected: bundleExpected,
		// Tenancy half of the org lock (adversarial review P2-8):
		// org-authoritative over the whole catalog on a MANAGED node,
		// a floor over the rules the bundle names on an individual
		// one. Resolved from the org's SIGNED enrolment grant, the
		// same input `observer org status` reports.
		ManagedTenancy: managedTenancy,
		// The node's own dashboard and proxy ports, for R-165's
		// expanded-path reading (v1.49.2 lane GUARD round 5, review R4-S2).
		NodePorts: guardNodePorts(cfg),
		// CG-16: block texts name the CLI where the Security page is hidden.
		ApprovalPageHidden: approvalPageHiddenLookup(cfg, storeOpenerFor(st), nil),
		OnPolicyState: func(ps guard.PolicyState) {
			// Project layers load lazily mid-run; use a fresh
			// short-lived context rather than the (possibly long-gone)
			// composition ctx.
			recCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, rerr := st.RecordGuardPolicyState(recCtx, store.GuardPolicyStateRow{
				Layer: ps.Layer, Path: ps.Path, Version: ps.Version,
				ContentHash: ps.ContentHash,
				LoadedAt:    time.Now().UTC(),
			}); rerr != nil {
				logger.Warn("guard: policy-state record failed", "layer", ps.Layer, "path", ps.Path, "err", rerr)
			}
		},
	})
	if err != nil {
		logger.Warn("guard: construction failed; daemon runs unguarded", "err", err)
		return nil
	}
	for _, issue := range g.LoadIssues() {
		logger.Warn("guard: policy load issue", "issue", issue)
	}
	// R-112 to R-114 (D-761): the per-project git alias table this
	// daemon's gitAliasLoop publishes beside the database.
	g.SetGitAliasLookup(fileGitAliasLookup(gitalias.Path(cfg.Observer.DBPath), logger))
	// §6.3 approvals: blocking verdicts consult the grant register.
	// The daemon's store handle is long-lived, so the lookup is one
	// indexed read; an error reports no grant (fail-safe to enforcement)
	// and the guard records it on the verdict (P-232).
	g.SetApprovalLookup(func(ruleID, sessionID, rootHash string) (bool, error) {
		lctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return st.ApprovalActiveFor(lctx, ruleID, sessionID, rootHash, time.Now().UTC())
	})
	// The same register read, naming the covering approval and its grantor so
	// a verdict says which approval covered it (plan section 13.7).
	g.SetApprovalCoverLookup(func(ruleID, sessionID, rootHash string) (guard.ApprovalCover, error) {
		lctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		c, err := st.ApprovalCoverFor(lctx, ruleID, sessionID, rootHash, time.Now().UTC())
		return guard.ApprovalCover{Found: c.Found, ID: c.ID, GrantedBy: c.GrantedBy}, err
	})
	// Org access grants (request-grants G3): the same claim the hook
	// process composes, over the daemon's long-lived handle.
	g.SetOrgGrantClaim(newOrgGrantClaim(daemonOrgGrantOpener(st), 2*time.Second))
	g.SetRequestAccessBase(requestAccessBase(cfg))
	// §6.3 project scope on the PROXY lane (adversarial review P2-7).
	// A proxy egress/injection/budget event is built from a request
	// body, which carries no path, so scope='project' grants could
	// never match there. Resolve the root from the session id through
	// THE existing resolver - the one the dashboard's approvals POST
	// already anchors a project grant with - so both lanes agree on
	// what project a session belongs to. Guard calls it only on the
	// blocking path, and only for an event that carries no root of its
	// own (the hook lane always does).
	g.SetSessionProjectRootLookup(func(sessionID string) string {
		lctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		root, err := st.ProjectRootForSession(lctx, sessionID)
		if err != nil {
			logger.Debug("guard: project root for session unavailable", "session_id", sessionID, "err", err)
			return ""
		}
		return root
	})
	// ONE SUBJECT IDENTITY for the org's per-tool / per-model caps (bundle
	// BUD-N, adversarial review P1-3). The cap's id, the accounting key and the
	// stamped event are all folded through THIS function, so an org cap on
	// `claude-sonnet-5` matches a node that captured `claude-sonnet-5-20260501`
	// instead of silently governing nothing.
	//
	// It resolves the price table LAZILY, per call, for the same reason the
	// budget lookup below does: the process cost engine is composed by
	// buildProxy, which runs AFTER this guard is assembled, and constructing one
	// here would create a second pricing truth.
	resolveSubject := budgetSubjectResolver(cfg.Observer.DBPath)
	g.SetBudgetSubjectResolver(resolveSubject)
	// §12.1 budget lookup: spend-so-far for the B-601/B-602 rows and
	// the §4.4 cost matchers. Guard caches per session (30s TTL), so
	// this SUM query runs at most ~2/min/session; errors report
	// ok=false (rules fail toward silence, never a spurious breach).
	// Wired whenever the guard runs — user cost-matcher rules work
	// even with no [guard.budget] thresholds set.
	accountingLookup := guard.BudgetAccountingLookup(func(sessionID string, accounting guard.BudgetAccountingContext) (guard.BudgetSnapshot, bool) {
		lctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		now := time.Now().UTC()
		// Calendar day / calendar month in the ORG BUDGET's own timezone when
		// one governs those windows, UTC otherwise; rolling 7 days for the
		// weekly window (§1.3), which has no calendar and therefore no zone.
		// The boundaries are caller-supplied precisely so the day-boundary
		// policy can vary (store/guard.go), and the node must bucket the same
		// calendar day the dashboard percentage and the alert ladder do.
		dayStart, weekStart, monthStart := budgetWindowStarts(now, accounting.Calendars)
		// The process engine is composed by buildProxy before this guard is
		// assembled. Look it up without acquiring or constructing one here:
		// acquireProcessGuard holds processGuards.mu while composing the guard,
		// and a nested engine construction would create a second pricing truth.
		engine := lookupProcessCostEngine(cfg.Observer.DBPath)
		table := engine.Table()
		pricer := guardBudgetTablePricer(table)
		if accounting.Managed {
			identity, active, err := orgclient.CurrentBudgetIdentity(lctx, st)
			if err != nil || !active || accounting.BudgetBinding == "" || identity.Binding != accounting.BudgetBinding {
				return guard.BudgetSnapshot{}, false
			}
			pricer = managedBudgetTablePricer(table, accounting.BudgetBinding)
		}
		// ONE LEDGER (W2-LEDGER, gap row A23; review D1, D2): the gateway
		// figures of the org's signed body for the enrollment epoch this
		// guard's engine was composed for, read for EVERY lookup that names
		// one, managed or not (budgetGatewayLedger). The read then reports
		// the gateway-recorded part of each window, and the part after the
		// figures' cutoff, so the guard can compose them at stamp time.
		ledger, ferr := budgetGatewayLedger(lctx, st, g, accounting.BudgetBinding, dayStart, monthStart)
		if ferr != nil {
			logger.Warn("guard: budget gateway figures unavailable; composing without them", "err", ferr)
		}
		spend, err := st.GuardBudgetSpendPriced(
			lctx, sessionID, dayStart, weekStart, monthStart, pricer,
			store.GuardBudgetReadOptions{
				Managed: accounting.Managed, ResolveSubject: resolveSubject,
				GatewayFigureCutoff: ledger.Figures.Cutoff(),
			},
		)
		if err != nil {
			logger.Warn("guard: budget spend lookup failed", "err", err)
			return guard.BudgetSnapshot{}, false
		}
		if spend.UnpricedRows > 0 {
			logger.Debug("guard: budget spend has unpriced usage",
				"rows", spend.UnpricedRows, "tokens", spend.UnpricedTokens,
				"unpriced_windows", spend.UnpricedWindows,
				"unpriced_tools", spend.UnpricedTools,
				"fallback_models", spend.FallbackModels,
				"unpriced_models", spend.UnpricedModels,
				"pricing_sources", spend.PricingSources)
		}
		if accounting.Managed {
			// Report, never deny (ruling A3): the coverage this read observed
			// is what the node's budget posture carries to the org and what
			// `observer guard status` prints. Recorded here because this is
			// the one read that priced the cap's own windows - computing it a
			// second time elsewhere would be a second accounting truth.
			recordBudgetPricingCoverage(cfg.Observer.DBPath, budgetPricingCoverageOf(spend))
		}
		snap := guard.BudgetSnapshot{
			WeeklyUSDExpiresAt: spend.WeeklyExpiresAt,
			SessionUSD:         spend.SessionUSD,
			DailyUSD:           spend.DailyUSD,
			WeeklyUSD:          spend.WeeklyUSD,
			MonthlyUSD:         spend.MonthlyUSD,
			// The PER-SUBJECT slice of the very same read (bundle BUD-N): the
			// organization's per-tool / per-model caps compare against these,
			// and because they came out of one query over one set of window
			// stamps they can never disagree with the node-wide numbers above
			// about which turns they counted. SessionTool lets the proxy
			// admission lane — which holds a session id and no tool — scope a
			// per-tool cap at all.
			ByTool:        subjectWindowsOf(spend.ByTool),
			ByModel:       subjectWindowsOf(spend.ByModel),
			SessionTool:   spend.SessionTool,
			SessionModel:  spend.SessionModel,
			GatewayLedger: withGatewaySplit(ledger, spend.Gateway),
			// UNPRICED ROWS NO LONGER CLOSE A WINDOW (ruling A2, 2026-09-15).
			// They are priced by the fallback ladder and counted; what is left
			// unavailable here is only what the price table itself could not
			// establish, set below when the witness or the enrollment binding
			// fails.
		}
		priceWitness := table.PricingDocumentWitness()
		snap.PricingDocumentWitness = guard.BudgetDocumentWitness{
			Known: priceWitness.Known, Present: priceWitness.Present, SHA256: priceWitness.SHA256,
		}
		if accounting.Managed && (!priceWitness.Valid() || table.EnrollmentBinding() != accounting.BudgetBinding) {
			// An unverified cold-start table cannot establish measured org spend.
			// Even an explicit-empty document must belong to this enrollment.
			// Classify that as unavailable accounting here so the hard policy can
			// refuse work; a measured denial with no durable witness would only
			// fail the later signal fence and leave the process running.
			snap.USDUnavailable = policy.BudgetUnavailableWindows{
				Session: true, Daily: true, Weekly: true, Monthly: true,
			}
		}
		if engine != nil && table != nil {
			snap.AccountingEvidence = &guard.BudgetAccountingEvidence{Fence: func(ctx context.Context, action func() error) error {
				return engine.WithPricingTable(ctx, table, action)
			}}
		}
		// TOKEN windows for the B-621..B-624 rows (org-budget plan §3.3c).
		// Read in the SAME lookup, over the SAME window boundaries, so a
		// token budget and a dollar budget can never disagree about which
		// turns they counted. A token read error marks those windows unavailable
		// so a configured hard token cap cannot admit on a fabricated zero.
		if tok, terr := st.GuardBudgetTokens(lctx, sessionID, dayStart, weekStart, monthStart, store.GuardBudgetReadOptions{Managed: accounting.Managed}); terr != nil {
			logger.Warn("guard: budget token lookup failed", "err", terr)
			snap.TokensUnavailable = policy.BudgetUnavailableWindows{
				Session: true,
				Daily:   true,
				Weekly:  true,
				Monthly: true,
			}
		} else {
			snap.TokensUnavailable = policy.BudgetUnavailableWindows{
				Session: tok.Unavailable.Session,
				Daily:   tok.Unavailable.Daily,
				Weekly:  tok.Unavailable.Weekly,
				Monthly: tok.Unavailable.Monthly,
			}
			snap.SessionTokens = tok.SessionTokens
			snap.DailyTokens = tok.DailyTokens
			snap.WeeklyTokens = tok.WeeklyTokens
			snap.WeeklyTokensExpiresAt = tok.WeeklyExpiresAt
			snap.MonthlyTokens = tok.MonthlyTokens
			// The parent-thread fold (gap row C8): the session token window
			// counts the lineage family's other sessions, as the dollar
			// window already does inside GuardBudgetSpendPriced.
			snap.SessionTokens += spend.SessionFamilyTokens
		}
		// Provider usage-window utilization (B-610..B-613). Advisory-
		// grade and node-wide; a missing window leaves the fields 0
		// (limit rules treat 0 as no-match). A read error is
		// non-fatal — the $ windows still stamp.
		if u5, u7, ok, uerr := st.LatestLimitWindows(lctx); uerr != nil {
			logger.Warn("guard: limit-window lookup failed", "err", uerr)
		} else if ok {
			snap.Util5h, snap.Util7d = u5, u7
		}
		return snap, true
	})
	g.SetBudgetAccountingLookup(accountingLookup)
	// The budget-warning service measures per-tool / per-model caps through
	// THIS lookup (budgetwarn_subjects.go, Sol A5-04): one accounting owner for
	// what the guard enforces and what the developer is warned about.
	registerProcessBudgetAccounting(cfg.Observer.DBPath, accountingLookup)
	// §9.2 pin lookup: pinned-and-approved MCP servers stop marking
	// mcp_unpinned taint. One indexed read, only on MCP-result paths;
	// errors report false (fail toward "unpinned", never toward
	// silently trusting a server).
	g.SetMCPPinLookup(func(server string) bool {
		lctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ok, err := st.GuardMCPServerApproved(lctx, server)
		return err == nil && ok
	})
	// Prompt-submit reconsider-once persistence (Group 3, phase-3a
	// review — the proxy-lane follow-up docs/guard-prompt.md's "Two
	// follow-ups" section names). Mirrors cmd/observer/hook.go:836's
	// wiring almost verbatim, except this Guard is daemon-shared and
	// already holds a long-lived `st *store.Store` handle (unlike the
	// hook process's short-lived per-call db.Open/Close), so it calls
	// st directly — the same simplification SetApprovalLookup and
	// SetBudgetLookup above already make. Until this was wired, every
	// proxy-lane ask-once/redact finding hit
	// !g.promptReconsiderWired() and degraded to an unconditional
	// block (DegradedFrom:"store_unwired") — safe (nothing forwards
	// unconfirmed), but not the designed "block once, then allow an
	// identical resend" UX, and not the cross-lane confirm
	// (docs/guard-prompt.md "Cross-lane confirm") either, since there
	// was no shared store state to confirm against.
	g.SetPromptReconsiderStore(guard.PromptReconsiderFuncs{
		Lookup: func(fp string, now time.Time) (time.Time, bool, error) {
			lctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			row, ok, err := st.LookupPromptReconsider(lctx, fp, now)
			return row.WarnedAt, ok, err
		},
		Record: func(fp, sessionID, tool, detectors string, warnedAt, expiresAt time.Time) error {
			rctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			return st.RecordPromptWarned(rctx, store.PromptReconsiderRow{
				Fingerprint: fp, SessionID: sessionID, Tool: tool, Detectors: detectors,
				WarnedAt: warnedAt, ExpiresAt: expiresAt,
			})
		},
		Confirm: func(fp string, now time.Time) (bool, error) {
			cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			return st.ConfirmPromptReconsider(cctx, fp, now)
		},
	})
	// Post-hoc prompt lane dedupe (prompt-guard coverage audit
	// 2026-10-02): a captured prompt a hook/proxy lane already judged is
	// not recorded a second time. Errors report false — a duplicate flag
	// is noise, a missed one is the silent gap the lane closes.
	g.SetPromptPreSendLookup(preSendPromptLookup(st, logger))
	// §9.2 config-change re-scan: a watcher-ingested write to a
	// locate-table MCP registry file re-runs the config scan
	// (debounced — editor save bursts coalesce to one pass).
	if r := newMCPSecRunner(configGuardMCP{
		Pinning:             cfg.Guard.MCP.Pinning,
		PoisoningHeuristics: cfg.Guard.MCP.PoisoningHeuristics,
	}, st, g, logger); r != nil {
		g.SetMCPRescan(debouncedMCPRescan(r, 5*time.Second))
	}
	// §13.2 dialect drift re-check: a watcher-ingested write to a
	// compiled native config (settings.json, opencode.json) re-checks
	// drift against policy — the same config-watch trigger the MCP
	// re-scan rides, second consumer (one mechanism, two consumers).
	if dr := newDialectRunner(configGuardDialects{
		Compile: cfg.Guard.Dialects.Compile,
		Targets: cfg.Guard.Dialects.Targets,
	}, st, g, logger); dr != nil {
		g.SetDialectRescan(dr.watchPaths(), debouncedDialectRescan(dr, 5*time.Second))
	}
	return g
}

// managedTenancyLookup resolves Enterprise-Managed Tenancy for the guard's
// org-lock seam (guard.Options.ManagedTenancy) off the node's own durable
// enrolment + SIGNED grant, through the SAME loader + govern.Resolve pair
// every other tenancy consumer uses (budgetlaunch.go, the node governance
// handle) - never a second definition of "this node is managed".
//
// Two properties the caller depends on:
//
//   - It is CACHED (60s) because tenancy is durable state read on a blocking
//     decision path, and it is a FUNC rather than a construction-time bool
//     because a node can enrol under a running daemon.
//   - A read ERROR keeps the last known answer rather than reporting
//     "individual": a transient DB failure must never be what widens the set
//     of rules a developer may locally approve. With no answer yet, an error
//     reports managed (the conservative default the guard also applies to an
//     unwired process).
//
// The read itself runs with NO lock held (the dashboard's orgOverrides
// precedent): the mutex only guards the cached tuple, so a stale-but-known
// answer is served immediately to every caller while one refresh is in
// flight, and a blocking decision never queues behind a DB read.
// preSendPromptLookup builds the post-hoc prompt lane's dedupe lookup over
// st (guard.PromptPreSendLookup). Shared by the daemon guard and the
// `observer guard rescan|simulate` replay so both judge a captured prompt
// the same way. A store error is logged at debug and reports false.
func preSendPromptLookup(st *store.Store, logger *slog.Logger) guard.PromptPreSendLookup {
	return func(sessionID, digest string, at time.Time) bool {
		lctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ok, err := st.PreSendPromptJudged(lctx, sessionID, digest, at)
		if err != nil {
			if logger != nil {
				logger.Debug("guard: pre-send prompt lookup failed", "session_id", sessionID, "err", err)
			}
			return false
		}
		return ok
	}
}

func managedTenancyLookup(st *store.Store) func() bool {
	return tenancyLookup(st, func(e govern.Effective) bool { return e.Managed })
}

// tenancyLookup is managedTenancyLookup's cached reader with the managed
// test injected: pick reads the resolved governance (code security's
// variant, codeSecurityManagedLookup, also reads OwnerManaged). The cache,
// the error rule and the conservative default are the same for both.
func tenancyLookup(st *store.Store, pick func(govern.Effective) bool) func() bool {
	if st == nil {
		return nil
	}
	loader := governanceIdentityLoader(st)
	if loader == nil {
		return nil
	}
	var (
		mu      sync.Mutex
		at      time.Time
		known   bool
		val     bool
		loading bool
	)
	const ttl = 60 * time.Second
	return func() bool {
		mu.Lock()
		fresh := known && time.Since(at) < ttl
		switch {
		case fresh, known && loading:
			// Fresh, or a refresh is already in flight and we have a
			// previous answer: serve it rather than pile on.
			cached := val
			mu.Unlock()
			return cached
		}
		loading = true
		mu.Unlock()

		resolved, ok := true, false // an unreadable identity stays conservative
		lctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		grant, live, err := loader(lctx)
		cancel()
		switch {
		case err != nil:
			// Keep the last known answer below; with none, stay conservative.
		case grant == nil:
			// Unenrolled, or a tombstoned generation: an individual node.
			resolved, ok = false, true
		default:
			resolved, ok = pick(govern.Resolve(govern.Delivered{}, grant, live, time.Now().UTC())), true
		}

		mu.Lock()
		defer mu.Unlock()
		loading = false
		if !ok {
			if known {
				return val
			}
			return resolved
		}
		at, known, val = time.Now(), true, resolved
		return val
	}
}

// budgetSubjectResolver builds the ONE identity rule a per-tool / per-model
// budget cap is compared under.
//
//   - a TOOL id has no alias ladder anywhere in the product — an adapter id is
//     a fixed vocabulary — so it resolves to the plain normalisation.
//   - a MODEL id resolves through the PRICE TABLE's own ladder
//     (cost.Table.ResolveModelKey: exact -> :free -> date-stripped -> family ->
//     router-prefix retry), which is the only component that already knows two
//     model strings can name one model. A model the table has never seen keeps
//     its own id, which is the honest fallback: the cap still matches an
//     identically-spelled row and still misses a differently-spelled one, and
//     the node reports that miss through BudgetPostureRow.OrgSubjectUnmatched
//     rather than hiding it.
//
// The engine is looked up per call rather than captured, because the process
// cost engine is composed by buildProxy AFTER the guard is assembled, and a
// nil engine simply degrades to the normalisation.
func budgetSubjectResolver(dbPath string) func(kind, id string) string {
	return func(kind, id string) string {
		norm := guard.NormalizeBudgetSubjectID(id)
		if norm == "" || kind != policy.BudgetSubjectKindModel {
			return norm
		}
		engine := lookupProcessCostEngine(dbPath)
		if engine == nil {
			return norm
		}
		table := engine.Table()
		if table == nil {
			return norm
		}
		if key, ok := table.ResolveModelKey(norm); ok {
			return guard.NormalizeBudgetSubjectID(key)
		}
		return norm
	}
}

// subjectWindowsOf converts the store's per-subject window totals into the
// guard's shape. Two plain types across one seam, converted at the boundary —
// the same one-seam-per-integration-point rule every other type on this path
// follows (CLAUDE.md #2): internal/store must not import internal/policy and
// internal/guard must not learn a store type.
func subjectWindowsOf(in map[string]store.GuardBudgetSubjectWindows) map[string]policy.BudgetWindowAmounts {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]policy.BudgetWindowAmounts, len(in))
	for id, w := range in {
		out[id] = policy.BudgetWindowAmounts{
			SessionUSD: w.SessionUSD, DailyUSD: w.DailyUSD,
			WeeklyUSD: w.WeeklyUSD, MonthlyUSD: w.MonthlyUSD,
			SessionTokens: w.SessionTokens, DailyTokens: w.DailyTokens,
			WeeklyTokens: w.WeeklyTokens, MonthlyTokens: w.MonthlyTokens,
		}
	}
	return out
}
