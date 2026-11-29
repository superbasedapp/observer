package store

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/spendverdict"
)

// GuardBudgetReadOptions selects the evidence required by managed hard caps.
// Managed rejects unverified stored prices, incomplete counters and ambiguous
// proxy/native overlap. Omission preserves the existing advisory accounting.
type GuardBudgetReadOptions struct {
	Managed bool
	// ResolveSubject folds a captured tool/model id onto the identity the
	// organization's per-subject caps were composed onto, so ByTool / ByModel
	// are keyed by the same spelling the cap carries (bundle BUD-N,
	// adversarial review P1-3).
	//
	// It is INJECTED because the rule lives in the price table — `gpt-5` and
	// `gpt-5-20260501` are one model to the pricing ladder and two strings to
	// this package — and internal/store must not reach into the cost engine to
	// find that out. The command boundary passes the SAME function it gives the
	// guard, which is what makes a cap, an accounting key and a stamped event
	// agree.
	//
	// nil is the plain trim+lowercase normalisation, byte-identical to the read
	// that shipped before this field existed.
	ResolveSubject func(kind, id string) string
	// GatewayFigureCutoff is the as-of time of the gateway figure the caller
	// will compose with this read (internal/ledgerofrecord, W2-LEDGER): the
	// gateway-recorded turns stamped after it are reported separately
	// (GuardBudgetGatewaySplit.*After*), because the figure cannot contain
	// them yet. Zero reports none.
	GatewayFigureCutoff time.Time
}

// gatewayFigureCutoff returns the first non-zero cutoff, or zero.
func gatewayFigureCutoff(options []GuardBudgetReadOptions) time.Time {
	for _, option := range options {
		if !option.GatewayFigureCutoff.IsZero() {
			return option.GatewayFigureCutoff
		}
	}
	return time.Time{}
}

func managedBudgetRead(options []GuardBudgetReadOptions) bool {
	for _, option := range options {
		if option.Managed {
			return true
		}
	}
	return false
}

// budgetSubjectResolver returns the first injected resolver, or nil.
func budgetSubjectResolver(options []GuardBudgetReadOptions) func(kind, id string) string {
	for _, option := range options {
		if option.ResolveSubject != nil {
			return option.ResolveSubject
		}
	}
	return nil
}

// GuardBudgetPricer prices one stored usage row for the guard's dollar
// budget. The source string is retained in the returned spend metadata so a
// caller can distinguish an exact/org rate from a family fallback. ok=false
// means that the row is unpriced and must contribute no dollars.
//
// The callback is deliberately a pure seam. The command layer supplies the
// process-wide cost engine; store only performs the bounded read and the
// proxy/watcher de-duplication that the guard already uses.
type GuardBudgetPricer func(model string, at time.Time, split PushTokenSplit) (usd float64, source string, ok bool)

// GuardBudgetSpendResult is the guard's dollar spend plus the accounting
// metadata needed to report coverage honestly. Unpriced rows remain visible
// through UnpricedRows and UnpricedTokens and never become invented dollars;
// UnpricedWindows records which windows held a row no ladder tier could price.
//
// REPORTING, NEVER DENIAL (ruling A1/A2, 2026-09-15). UnpricedWindows and
// UnpricedTools describe coverage; they no longer make a budget window
// unavailable at the guard, because a model with no org or exact rate is the
// ORDINARY state of most adapters and stopping a developer's process over it
// denied work the node's own dashboard was pricing perfectly well.
type GuardBudgetSpendResult struct {
	GuardBudgetWindows
	PricedRows      int
	UnpricedRows    int
	UnpricedTokens  int64
	UnpricedWindows GuardBudgetUnavailableWindows
	// UnpricedTools scopes unpriced-but-billable usage to the tool that
	// produced it. token_usage rows name their tool, so a model only one
	// adapter emits - and that no ladder tier can price - is attributed to that
	// tool rather than to the whole node. Rows that name no tool (proxy
	// api_turns) and invalid rows of any origin stay in the node-wide
	// UnpricedWindows above, because nothing narrower is provable.
	// Filled by managed reads only; advisory accounting is unchanged.
	UnpricedTools map[string]GuardBudgetUnavailableWindows
	// FallbackModels names the distinct models that WERE priced, but through a
	// rung the org did not author: a date-stripped, family or local rate, or the
	// adapter's own stored cost. Their dollars DO count against the cap; they
	// are estimates rather than the org's number.
	//
	// It is a separate list from UnpricedModels because the two are opposite
	// facts about a cap (BUDGET-COV-3): one counts at an estimated rate, the
	// other silently under-reads the cap at $0. One combined list let a single
	// true miss choose the wording for every model on it - which is how a
	// correctly family-priced model that had just tripped a live cap was
	// reported as having "no rate at all".
	// Sorted and bounded by guardBudgetMaxUnpricedModels; filled by managed and
	// advisory reads alike (reporting only: the cap math never reads it).
	FallbackModels []string
	// UnpricedModels names the distinct models behind the TRUE MISSES in
	// UnpricedRows: rows nothing in the ladder could price, not even the
	// adapter's own stored cost. They contribute $0 to the cap. Sorted and
	// bounded by guardBudgetMaxUnpricedModels, because it exists to be READ - by
	// `observer guard status` and, through the enum-only posture row, by the org
	// Budgets coverage note - not to be joined against.
	//
	// It deliberately does NOT include invalid rows: those are unpriced because
	// their counters or timestamp are broken, and naming their model would
	// accuse a model that may well have a perfectly good rate.
	// Filled by managed and advisory reads alike (reporting only).
	UnpricedModels []string
	// InvalidRows counts the invalid rows among UnpricedRows, and
	// InvalidReasons splits them by reason (the GuardBudgetInvalid*
	// vocabulary), so a status line can say WHY they count as $0 instead of
	// a bare count (demo bug #5). InvalidTools names the tools behind them,
	// sorted and bounded like the model lists. All three are zero when no row
	// is invalid.
	InvalidRows    int
	InvalidReasons map[string]int
	InvalidTools   []string
	// WeeklyExpiresAt is the first instant a counted positive row leaves the
	// rolling seven-day window. A measured weekly denial must be re-evaluated
	// at this boundary even when policy and prices have not changed.
	WeeklyExpiresAt time.Time
	// PricingSources counts priced rows by source (for example "exact",
	// "org", "family", or "stored"). It is nil when no priced read was
	// performed. The map is freshly allocated for each result.
	PricingSources map[string]int
	// ByTool / ByModel are the SAME windows, in BOTH units, narrowed to one
	// tool or one model — the per-subject slice of this one read (bundle
	// BUD-N). They feed the organization's per-tool / per-model caps.
	//
	// ONE QUERY, ONE SET OF WINDOWS, ONE DE-DUPLICATION RULE: they are
	// accumulated in the same row loop as the totals above, over the same
	// window stamps and the same rows (the ones the stored sessionmsg dedup
	// verdicts count). A subject total measured over a second query could
	// disagree with the node-wide total about the same requests, and a
	// per-tool cap that contradicted the daily cap would be unexplainable to
	// the developer it stopped.
	//
	// Keys are NORMALIZED (trimmed, ASCII-lowercased): the organization typed
	// the cap's id, an adapter captured the row's, and they meet on one rule.
	//
	// A PROXY row's tool is its session's (sessions.tool): `api_turns` has no
	// tool column of its own (the proxy sees a provider and a model, not
	// which adapter dialed it), but the session it names does - the org's
	// spendCTE attributes it the same way. A proxy row outside every session
	// names no tool and is attributed to none. ByModel sees both substrates,
	// because both record the model.
	ByTool  map[string]GuardBudgetSubjectWindows
	ByModel map[string]GuardBudgetSubjectWindows
	// SessionTool is the tool behind the requested session's rows when they
	// all name the same one, "" when they disagree, name none, or there are
	// none. It exists for the PROXY admission lane, which holds a session id
	// and no tool: without it a per-tool cap could only ever bite on the
	// process-control pass. It is resolved from captured data, never guessed,
	// and an ambiguous session yields nothing rather than a coin flip.
	SessionTool string
	// SessionModel is SessionTool's sibling: the model behind the requested
	// session's rows when they all name the same one. The process-control pass
	// knows a session and a tool but no model, so without it a per-model cap
	// could not stop a running process. Same rule: unanimous or empty.
	SessionModel string
	// Gateway is the part of the daily and monthly totals the ledger-of-record
	// rule assigns to the org's AI gateway (internal/ledgerofrecord): proxy
	// rows stamped gateway authority. It is reported beside the totals, never
	// subtracted here: only a caller that also adds the gateway's committed
	// amount may remove it (ledgerofrecord.ComposeNode).
	Gateway GuardBudgetGatewaySplit
	// SessionFamily is the requested session's lineage family the session
	// window folded in (sessions.parent_thread_id, gap row C8): the root and
	// every descendant, the requested session included. Nil when the session
	// has no lineage. SessionUSD above already counts every member;
	// SessionFamilyTokens is the token spend of the members OTHER than the
	// requested session, for the caller to add to its own session token
	// window (the token read is a separate statement).
	SessionFamily       []string
	SessionFamilyTokens int64
}

// GuardBudgetSubjectWindows is one subject's spend in the four windows, in both
// units. It is the store's own shape; the guard converts it at the boundary,
// the same way it converts every other type that crosses this seam.
type GuardBudgetSubjectWindows struct {
	SessionUSD float64
	DailyUSD   float64
	WeeklyUSD  float64
	MonthlyUSD float64

	SessionTokens int64
	DailyTokens   int64
	WeeklyTokens  int64
	MonthlyTokens int64
}

// GuardBudgetUnavailableWindows identifies dollar windows that contain
// nonzero usage rows which could not be priced. A window with only empty,
// zero-token rows remains available: there is no spend to account for and a
// cap must not deny merely because an adapter emitted an empty event.
// Session is set only for the requested non-empty sessionID; the other fields
// describe the node-wide windows. The type deliberately lives in store so the
// bounded read can report its evidence without importing guard policy types.
type GuardBudgetUnavailableWindows struct {
	Session bool
	Daily   bool
	Weekly  bool
	Monthly bool
}

type guardBudgetSpendRow struct {
	source    int
	sessionID string
	timestamp string
	// orderedAt is the row's window-comparison key, computed to be identical
	// to the `ordered_at` column the node-wide token CTE derives in SQL
	// (guardbudget_time.go's guardBudgetTimestampOrderSQL) — including for a
	// malformed timestamp, which is the whole point of having it.
	orderedAt        string
	tool             string
	model            string
	inputTokens      int64
	outputTokens     int64
	cacheReadTokens  int64
	cacheCreation    int64
	cacheCreation1h  int64
	reasoningTokens  int64
	webSearchRequest int64
	storedUSD        float64
	fast             bool
	incomplete       bool
	// unverified: a token_usage row whose reliability is neither accurate
	// nor approximate, or whose source is not a capture source. A managed
	// read counts it as invalid (reason unverified_tokens); an advisory
	// read prices it like any other row.
	unverified bool
	// route / authority are a proxy row's authority stamps (api_turns.route,
	// authority_source; agent migration 095), the ledger-of-record rule's
	// path fact. Empty on a transcript row.
	route     string
	authority string
}

// GuardBudgetSpendPriced is the bounded read-time companion to
// GuardBudgetSpend. It reads proxy and watcher rows in one UNION query, each
// arm filtered and shaped by the stored sessionmsg dedup verdicts
// (internal/spendverdict): a transcript row Derive does not count is not
// read, a twinned proxy row carries its twin's visible output + reasoning
// (and, when that twin was fast, the fast tier with its standard-tier stored
// cost cleared so it is re-priced), and a proxy row the session-cumulative
// reconciliation dropped is not read. Every remaining row is summed - the
// session header's rule, replacing the per-session MAX(proxy, watcher) merge
// (lane R2-ONERULE). Local advisory reads retain positive stored prices;
// managed reads reprice every row using exact/org rates, and a row that
// cannot be priced makes ITS TOOL's windows unavailable (UnpricedTools) when
// it names one, the node's windows otherwise.
//
// Normal rows are bounded by the earliest non-zero window start. Managed
// reads additionally detect malformed timestamps on every row written since
// the window opened (guardBudgetMalformedFloorSQL, T-422), since those rows
// cannot safely be assigned to a window; a malformed row written before the
// window opened belongs to none of them. The caller bounds query time.
// Other rows older than that bound are included only when they belong to
// sessionID, because session budgets span the session lifetime. The production
// caller supplies all three window starts. Missing bounds or a missing pricer
// produce an error for managed reads; advisory reads use the original lookup.
//
// Invalid stored costs make their windows unavailable, even without token
// rows; they cannot reduce
// other spend or turn corrupt data into measured zero. A callback result is
// accepted only when it is finite, non-negative, and marked ok; unknown,
// negative, NaN, and infinite results stay unpriced.
func (s *Store) GuardBudgetSpendPriced(
	ctx context.Context,
	sessionID string,
	dayStart, weekStart, monthStart time.Time,
	pricer GuardBudgetPricer,
	options ...GuardBudgetReadOptions,
) (GuardBudgetSpendResult, error) {
	managed := managedBudgetRead(options)
	if pricer == nil || dayStart.IsZero() || weekStart.IsZero() || monthStart.IsZero() {
		if managed {
			return GuardBudgetSpendResult{}, fmt.Errorf("store.GuardBudgetSpendPriced: managed accounting requires pricing and bounded windows")
		}
		spend, err := s.GuardBudgetSpend(ctx, sessionID, dayStart, weekStart, monthStart)
		return GuardBudgetSpendResult{GuardBudgetWindows: spend}, err
	}

	earliest := dayStart.UTC()
	if candidate := weekStart.UTC(); candidate.Before(earliest) {
		earliest = candidate
	}
	if candidate := monthStart.UTC(); candidate.Before(earliest) {
		earliest = candidate
	}
	// Keep the statement static so the SQL remains auditable and gosec cannot
	// mistake a value-dependent predicate for SQL composition. For a requested
	// session, the first arm retains its lifetime rows; the timestamp arm is
	// the node-wide bounded read. With no session, the first arm is disabled.
	now := time.Now()
	args := append(guardBudgetUsageArgs(managed, sessionID, earliest, now),
		guardBudgetUsageArgs(managed, sessionID, earliest, now)...)
	s.refreshSpendVerdictsBounded(ctx)
	//nolint:gosec // G202: the WHERE / verdict fragments are closed constant SQL; all caller values are bound in args.
	q := guardBudgetSpendPricedSQLWith(managed, true)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return GuardBudgetSpendResult{}, fmt.Errorf("store.GuardBudgetSpendPriced: query: %w", err)
	}
	defer rows.Close()

	result := GuardBudgetSpendResult{PricingSources: map[string]int{}}
	dayStamp := guardBudgetWindowStamp(dayStart)
	weekStamp := guardBudgetWindowStamp(weekStart)
	monthStamp := guardBudgetWindowStamp(monthStart)
	fallbackModels := map[string]struct{}{}
	unpricedModels := map[string]struct{}{}
	invalidTools := map[string]struct{}{}
	subjects := newSubjectSpend(budgetSubjectResolver(options))
	cutoffStamp := ""
	if cutoff := gatewayFigureCutoff(options); !cutoff.IsZero() {
		cutoffStamp = guardBudgetWindowStamp(cutoff)
	}

	for rows.Next() {
		r, err := scanGuardBudgetSpendRow(rows)
		if err != nil {
			return GuardBudgetSpendResult{}, fmt.Errorf("store.GuardBudgetSpendPriced: scan: %w", err)
		}

		usd, sourceName, priced, invalid := priceGuardBudgetRow(r, pricer, managed)
		classifyGuardBudgetRow(&result, r, sourceName, priced, invalid, fallbackModels, unpricedModels, invalidTools)
		if managed && !validGuardBudgetTimestamp(r.timestamp) {
			// A malformed time cannot be assigned to a known calendar window.
			result.UnpricedWindows.Daily, result.UnpricedWindows.Weekly, result.UnpricedWindows.Monthly = true, true, true
			result.UnpricedWindows.Session = result.UnpricedWindows.Session || (sessionID != "" && r.sessionID == sessionID)
		}

		// THE WINDOW KEY, and why there are two lines here instead of one
		// (adversarial review of BUD-N, P2-7). A well-formed stamp normalizes to
		// the canonical nine-fraction-digit form so a lexical `>=` against a
		// window boundary orders correctly. A MALFORMED one does not parse, so
		// r.timestamp stayed RAW and compared against the boundary as whatever
		// bytes the writer left — while the node-wide TOKEN totals, which are
		// SQL, bucket every row by `ordered_at`, the same substring expression
		// applied unconditionally (guardbudget_time.go). One malformed row could
		// therefore land in the daily token total and not in the per-subject one
		// over the same rows. r.orderedAt mirrors the SQL expression in Go so the
		// subject buckets and the token CTE key a bad timestamp identically.
		if at, err := time.Parse(time.RFC3339Nano, r.timestamp); err == nil {
			r.timestamp = guardBudgetWindowStamp(at)
			r.orderedAt = r.timestamp
		} else {
			r.orderedAt = guardBudgetOrderedAt(r.timestamp)
		}

		if priced {
			result.PricedRows++
			result.PricingSources[sourceName]++
		} else {
			recordGuardBudgetUnpriced(&result, r, invalid, managed, guardBudgetReadWindows{sessionID, dayStamp, weekStamp, monthStamp})
		}

		// ONE KEY PER ROW, and it is the SQL's. The node-wide dollar buckets,
		// the per-subject buckets and the token CTE now all compare
		// r.orderedAt, so a row lands in the same windows in every unit. For a
		// canonical UTC stamp orderedAt IS the normalized timestamp, so this is
		// a no-op for every row a writer of ours produced.
		subjects.add(r, usd, sessionID, dayStamp, weekStamp, monthStamp)
		result.Gateway.add(r, usd, dayStamp, monthStamp, cutoffStamp)
		if sessionID != "" && r.sessionID == sessionID {
			result.SessionUSD += usd
		}
		if r.orderedAt >= dayStamp {
			result.DailyUSD += usd
		}
		if r.orderedAt >= weekStamp {
			result.WeeklyUSD += usd
			result.WeeklyExpiresAt = nextGuardBudgetWeeklyExpiry(result.WeeklyExpiresAt, r.timestamp, usd)
		}
		if r.orderedAt >= monthStamp {
			result.MonthlyUSD += usd
		}
	}
	if err := rows.Err(); err != nil {
		return GuardBudgetSpendResult{}, fmt.Errorf("store.GuardBudgetSpendPriced: rows: %w", err)
	}

	result.ByTool, result.ByModel, result.SessionTool, result.SessionModel = subjects.fold()
	// THE PARENT-THREAD FOLD (gap row C8, Plane B half): a child session's
	// spend counts against its lineage's session total, so a subagent session
	// does not get a fresh session allowance. Read after the main statement
	// is closed; a failed family read keeps the requested session's own
	// total (the pre-fold number) and is logged, never fails the budget read
	// (review D5: it used to fail the whole read, so one bad lineage row
	// made every window of the session unavailable).
	if sessionID != "" {
		_ = rows.Close()
		family, familyUSD, familyTokens, ferr := s.sessionFamilySpend(ctx, sessionID, pricer, managed)
		if ferr != nil {
			slog.Default().Warn("store: budget session lineage not folded; the session window keeps its own spend",
				"session_id", sessionID, "err", ferr)
		} else if len(family) > 1 {
			result.SessionFamily = family
			result.SessionUSD += familyUSD
			result.SessionFamilyTokens += familyTokens
		}
	}
	result.FallbackModels = sortedBoundedModels(fallbackModels, guardBudgetMaxUnpricedModels)
	result.UnpricedModels = sortedBoundedModels(unpricedModels, guardBudgetMaxUnpricedModels)
	result.InvalidTools = sortedBoundedModels(invalidTools, guardBudgetMaxUnpricedModels)
	// A session observed through BOTH the proxy and the native parser is the
	// ordinary shape for any tool the daemon launches through :8820 and also
	// parses from its own store. It is not ambiguity: the stored dedup
	// verdicts count each turn once, and the overlap is never marked
	// unavailable (accounting-readiness correction, 2026-09-14).
	return result, nil
}

// guardBudgetRowScanner is the one method of *sql.Rows the row scan uses.
type guardBudgetRowScanner interface {
	Scan(dest ...any) error
}

// scanGuardBudgetSpendRow reads one row of guardBudgetSpendPricedSQL and
// applies the fast-twin lift: a row whose fast transcript twin lifts it to
// the fast tier had its stored cost priced at the standard wire tier, so that
// cost no longer stands (the cost engine's rule, loadProxyRows).
func scanGuardBudgetSpendRow(rows guardBudgetRowScanner) (guardBudgetSpendRow, error) {
	var r guardBudgetSpendRow
	var source, fast, lift, incomplete, unverified int
	if err := rows.Scan(
		&source, &r.sessionID, &r.timestamp, &r.tool, &r.model,
		&r.inputTokens, &r.outputTokens, &r.cacheReadTokens,
		&r.cacheCreation, &r.cacheCreation1h, &r.reasoningTokens,
		&r.webSearchRequest, &r.storedUSD, &fast, &lift, &incomplete, &unverified,
		&r.route, &r.authority,
	); err != nil {
		return guardBudgetSpendRow{}, err
	}
	r.source = source
	r.fast = fast != 0
	r.incomplete = incomplete != 0
	r.unverified = unverified != 0
	if lift != 0 && !r.fast {
		r.fast = true
		r.storedUSD = 0
	}
	return r, nil
}

// classifyGuardBudgetRow files one priced row on the coverage lists.
//
// TWO CLASSES, TWO LISTS (BUDGET-COV-3). A row the org's own rates did not
// price is either priced by a fallback rung - real dollars, counted against
// the cap, just not the org's number - or a true miss that counts as $0.
// Invalid rows name no model on either list: they are unpriced because their
// counters or timestamp are broken, not because of what produced them; they
// are named by reason and tool, never by model (see UnpricedModels).
func classifyGuardBudgetRow(
	result *GuardBudgetSpendResult,
	r guardBudgetSpendRow,
	sourceName string,
	priced, invalid bool,
	fallbackModels, unpricedModels, invalidTools map[string]struct{},
) {
	if !invalid && !guardBudgetOrgPriced(sourceName) && r.model != "" {
		if priced {
			fallbackModels[r.model] = struct{}{}
		} else {
			unpricedModels[r.model] = struct{}{}
		}
	}
	if !invalid {
		return
	}
	result.InvalidRows++
	if result.InvalidReasons == nil {
		result.InvalidReasons = map[string]int{}
	}
	result.InvalidReasons[sourceName]++
	if r.tool != "" {
		invalidTools[r.tool] = struct{}{}
	}
}

// sortedBoundedModels renders a model set as the deterministic, bounded slice
// the report carries. Sorted BEFORE the cap so the same corpus always names the
// same models: a set walk is random, and a coverage note that named a different
// pair of models on every push would read as churn rather than as a fact.
func sortedBoundedModels(set map[string]struct{}, limit int) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for model := range set {
		out = append(out, model)
	}
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func nonNegativeTokenCount(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

func hasGuardBudgetBillableUsage(r guardBudgetSpendRow) bool {
	return nonNegativeTokenCount(r.inputTokens) > 0 ||
		nonNegativeTokenCount(r.outputTokens) > 0 ||
		nonNegativeTokenCount(r.cacheReadTokens) > 0 ||
		nonNegativeTokenCount(r.cacheCreation) > 0 ||
		nonNegativeTokenCount(r.cacheCreation1h) > 0 ||
		nonNegativeTokenCount(r.reasoningTokens) > 0 ||
		nonNegativeTokenCount(r.webSearchRequest) > 0
}

// priceGuardBudgetRow resolves ONE row to dollars through the SAME ladder the
// rest of Observer prices with (ruling A1, 2026-09-15):
//
//	org > exact > date-stripped > family > local > the adapter's own stored cost
//
// The pricer seam owns the first five rungs (they are cost.Table's own
// resolution order and its PricingSource is what comes back); this function
// owns the tail: when nothing in the table matched, an adapter-reported cost
// on a row with valid counters is still real money and is counted.
//
// WHY MANAGED NO LONGER DEMANDS AN EXACT-OR-ORG RATE. It used to, and the
// result was the defect this ruling reverses: the node's dashboard priced a
// day at $0.97 through the fallback rungs while the managed read called the
// very same rows unpriced, reported the window unavailable, and the guard
// TERMed the developer's running process at "$0.26 of $2". Three truths on one
// node is worse than one imperfect truth: an org that wants exact rates
// authors them (`observer-org pricing`), and until it does, a family rate is
// the honest estimate every other surface already shows.
//
// A true miss with no stored cost still counts as $0 - and is FLAGGED, through
// the result's UnpricedRows/UnpricedModels - but it never denies. Invalid rows
// (NaN/negative/incomplete counters, a timestamp that belongs to no window) are
// flagged zero for the same reason: corrupt data must not become invented
// dollars, and it must not become a stopped process either.
//
// Advisory (individual) accounting is UNCHANGED: it keeps its adapter-reported
// cost first, exactly as it always has.
func priceGuardBudgetRow(r guardBudgetSpendRow, pricer GuardBudgetPricer, managed bool) (float64, string, bool, bool) {
	if reason := guardBudgetInvalidReason(r, managed); reason != "" {
		return 0, reason, false, true
	}
	if !managed && r.storedUSD > 0 {
		return r.storedUSD, "stored", true, false
	}
	at, _ := time.Parse(time.RFC3339Nano, r.timestamp)
	usd, sourceName, priced := pricer(r.model, at, PushTokenSplit{
		Input:             r.inputTokens,
		Output:            r.outputTokens,
		CacheRead:         r.cacheReadTokens,
		CacheCreation:     r.cacheCreation,
		CacheCreation1h:   r.cacheCreation1h,
		Reasoning:         r.reasoningTokens,
		WebSearchRequests: r.webSearchRequest,
		Fast:              r.fast,
	})
	if priced && sourceName != "" && !math.IsNaN(usd) && !math.IsInf(usd, 0) && usd >= 0 {
		return usd, sourceName, true, false
	}
	// The pricer declined - a genuine miss, or a managed read refusing an org
	// rate that belongs to a different enrollment. Either way the ladder is not
	// finished: the adapter's own reported cost is the last rung.
	if r.storedUSD > 0 {
		return r.storedUSD, "stored", true, false
	}
	if sourceName == "" {
		sourceName = "miss"
	}
	return 0, sourceName, false, false
}

// Invalid-row reasons, the closed vocabulary GuardBudgetSpendResult.
// InvalidReasons is keyed by (demo bug #5: `observer guard status` printed
// "unpriced_models=none-named(invalid-rows)" for 17,777 rows and nothing said
// what made them invalid). Each is the pricing source an invalid row reports.
const (
	// GuardBudgetInvalidTimestamp: a timestamp that belongs to no window
	// (managed reads only).
	GuardBudgetInvalidTimestamp = "invalid_timestamp"
	// GuardBudgetInvalidStored: a stored cost that is NaN, infinite or
	// negative.
	GuardBudgetInvalidStored = "invalid_stored"
	// GuardBudgetInvalidCounters: a negative token counter.
	GuardBudgetInvalidCounters = "invalid_counters"
	// GuardBudgetIncompleteCounters: a NULL token counter (managed only).
	GuardBudgetIncompleteCounters = "incomplete_counters"
	// GuardBudgetUnverifiedTokens: token counts the capture itself marks as
	// not provider-verified (reliability other than accurate/approximate,
	// or a non-capture source) - for example Claude Code transcripts, whose
	// output counts are streaming-time placeholders. A managed hard cap does
	// not count them (managed only).
	GuardBudgetUnverifiedTokens = "unverified_tokens"
	// GuardBudgetStoredWithoutUsage: a stored cost on a row with no billable
	// usage (managed only).
	GuardBudgetStoredWithoutUsage = "stored_without_usage"
)

// guardBudgetInvalidRules is the ordered invalid-row table: the first row
// whose test holds names the reason. "" (no row holds) is a valid row.
var guardBudgetInvalidRules = []struct {
	reason      string
	managedOnly bool
	test        func(guardBudgetSpendRow) bool
}{
	{GuardBudgetInvalidTimestamp, true, func(r guardBudgetSpendRow) bool { return !validGuardBudgetTimestamp(r.timestamp) }},
	{GuardBudgetInvalidStored, false, func(r guardBudgetSpendRow) bool {
		return math.IsNaN(r.storedUSD) || math.IsInf(r.storedUSD, 0) || r.storedUSD < 0
	}},
	{GuardBudgetInvalidCounters, false, func(r guardBudgetSpendRow) bool {
		return r.inputTokens < 0 || r.outputTokens < 0 || r.cacheReadTokens < 0 ||
			r.cacheCreation < 0 || r.cacheCreation1h < 0 || r.reasoningTokens < 0 || r.webSearchRequest < 0
	}},
	{GuardBudgetIncompleteCounters, true, func(r guardBudgetSpendRow) bool { return r.incomplete }},
	{GuardBudgetUnverifiedTokens, true, func(r guardBudgetSpendRow) bool { return r.unverified }},
	{GuardBudgetStoredWithoutUsage, true, func(r guardBudgetSpendRow) bool {
		return r.storedUSD > 0 && !hasGuardBudgetBillableUsage(r)
	}},
}

// guardBudgetInvalidReason walks guardBudgetInvalidRules for one row.
func guardBudgetInvalidReason(r guardBudgetSpendRow, managed bool) string {
	for _, rule := range guardBudgetInvalidRules {
		if rule.managedOnly && !managed {
			continue
		}
		if rule.test(r) {
			return rule.reason
		}
	}
	return ""
}

// guardBudgetMaxUnpricedModels bounds each coverage list (FallbackModels and
// UnpricedModels are bounded separately). Eight is the number the
// posture wire carries and a coverage sentence can name without becoming a
// list; a ninth distinct model tells an admin nothing the first eight did not.
const guardBudgetMaxUnpricedModels = 8

// guardBudgetOrgPriced reports whether a resolved pricing source is one of the
// two rungs the ORG itself authored. Everything else - the fallback rungs and
// the stored-cost tail - is a price the org did not set, which is the
// distinction the coverage report is built on.
func guardBudgetOrgPriced(source string) bool { return source == "exact" || source == "org" }

// guardBudgetOrderedAt is the Go mirror of guardBudgetTimestampOrderSQL: the
// first 19 characters, a dot, nine fractional digits (right-padded with zeros,
// truncated past nine) and a trailing Z.
//
// It exists so ONE rule orders a row for the per-subject buckets and for the
// node-wide token CTE. The SQL applies that expression to EVERY row, valid or
// not; the Go loop used to apply a parse-and-reformat that silently left a
// malformed timestamp in whatever bytes the writer wrote, so one bad row could
// be inside the daily token window and outside the daily per-tool window over
// the same corpus.
//
// It never reports validity — validGuardBudgetTimestamp owns that question, and
// a managed read still marks a malformed row's windows unavailable. This only
// decides which bucket a row lands in, exactly as SQLite decides it.
func guardBudgetOrderedAt(timestamp string) string {
	head := timestamp
	if len(head) > 19 {
		head = head[:19]
	}
	frac := "000000000"
	if len(timestamp) > 19 && timestamp[19] == '.' {
		// substr(timestamp,21,length(timestamp)-21) is SQLite's 1-based way of
		// saying "the fractional digits, dropping the trailing Z".
		if len(timestamp) > 21 {
			digits := timestamp[20 : len(timestamp)-1]
			frac = (digits + "000000000")[:9]
		}
	}
	return head + "." + frac + "Z"
}

func validGuardBudgetTimestamp(value string) bool {
	at, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && !at.IsZero()
}

// guardBudgetReadWindows are canonical UTC stamps used by the bounded query.
type guardBudgetReadWindows struct{ sessionID, day, week, month string }

// recordGuardBudgetUnpriced marks the windows an unpriced billable row leaves
// unaccounted. A managed read attributes the row to its TOOL when it names one
// (a proxy turn names its session's) and is otherwise well formed; an invalid
// row, or one naming no tool (a proxy turn outside every session), stays
// node-wide because nothing narrower is provable. Advisory reads keep the
// original node-wide behaviour unchanged.
func recordGuardBudgetUnpriced(result *GuardBudgetSpendResult, r guardBudgetSpendRow, invalid, managed bool, windows guardBudgetReadWindows) {
	result.UnpricedRows++
	result.UnpricedTokens += nonNegativeTokenCount(r.inputTokens) + nonNegativeTokenCount(r.outputTokens)
	if !invalid && !hasGuardBudgetBillableUsage(r) {
		return
	}
	scoped := managed && !invalid && r.tool != ""
	target := result.UnpricedWindows
	if scoped {
		target = result.UnpricedTools[r.tool]
	}
	if windows.sessionID != "" && r.sessionID == windows.sessionID {
		target.Session = true
	}
	// The same one key every other window comparison in this read uses.
	if r.orderedAt >= windows.day {
		target.Daily = true
	}
	if r.orderedAt >= windows.week {
		target.Weekly = true
	}
	if r.orderedAt >= windows.month {
		target.Monthly = true
	}
	if !scoped {
		result.UnpricedWindows = target
		return
	}
	if result.UnpricedTools == nil {
		result.UnpricedTools = make(map[string]GuardBudgetUnavailableWindows)
	}
	result.UnpricedTools[r.tool] = target
}

// PER-SUBJECT ACCUMULATION (bundle BUD-N).
//
// The organization can cap ONE TOOL or ONE MODEL, and those caps are enforced
// at the node's chokepoints like any other. What they need from this read is a
// per-subject slice of the very same numbers, which is why it is computed HERE,
// in the existing row loop, rather than by a second query: same rows (the ones
// the stored dedup verdicts count), same window stamps, same sums - so a
// session captured by both substrates counts once for a subject exactly as it
// counts once node-wide.

// subjectWindowKey identifies one accumulation bucket: a window and a subject.
type subjectWindowKey struct {
	window string
	kind   string
	id     string
}

// subjectSourceTotals is one bucket's running total in both units.
type subjectSourceTotals struct {
	usd    float64
	tokens int64
}

// subjectSpend accumulates every bucket plus the session's tool evidence.
type subjectSpend struct {
	buckets map[subjectWindowKey]subjectSourceTotals
	// sessionTools / sessionModels are the distinct tools and models the
	// REQUESTED session's rows named. More than one means the session is
	// ambiguous and the resolved value stays empty.
	sessionTools  map[string]struct{}
	sessionModels map[string]struct{}
	// resolve folds a captured id onto the identity the org's caps carry. nil
	// is the plain normalisation. See GuardBudgetReadOptions.ResolveSubject.
	resolve func(kind, id string) string
}

func newSubjectSpend(resolve func(kind, id string) string) *subjectSpend {
	return &subjectSpend{
		buckets:       map[subjectWindowKey]subjectSourceTotals{},
		sessionTools:  map[string]struct{}{},
		sessionModels: map[string]struct{}{},
		resolve:       resolve,
	}
}

// subjectID normalizes one captured id and folds it through the injected
// resolver. A resolver that answers "" is ignored: an emptied id would drop the
// row out of every subject bucket, which is a silent under-count of a cap.
func (s *subjectSpend) subjectID(kind, raw string) string {
	id := normalizeGuardBudgetSubject(raw)
	if id == "" || s == nil || s.resolve == nil {
		return id
	}
	if out := normalizeGuardBudgetSubject(s.resolve(kind, id)); out != "" {
		return out
	}
	return id
}

// subjectWindowsOf returns the windows one row belongs to. The session window
// is included only for the REQUESTED session, exactly as the node-wide read
// scopes it: a session total for some other session is not a window this read
// was asked for.
//
// The window comparison is against r.orderedAt, NOT r.timestamp, so a
// malformed stamp buckets exactly as the node-wide token CTE buckets it
// (adversarial review of BUD-N, P2-7). A well-formed row's two values are
// identical, so nothing else changes.
func subjectWindowsOf(r guardBudgetSpendRow, sessionID, day, week, month string) []string {
	out := make([]string, 0, 4)
	if sessionID != "" && r.sessionID == sessionID {
		out = append(out, guardBudgetWindowSession)
	}
	if r.orderedAt >= day {
		out = append(out, guardBudgetWindowDaily)
	}
	if r.orderedAt >= week {
		out = append(out, guardBudgetWindowWeekly)
	}
	if r.orderedAt >= month {
		out = append(out, guardBudgetWindowMonthly)
	}
	return out
}

// Window names, matching internal/policy's BudgetWindow* vocabulary. Re-stated
// here because store must not import policy; the guard boundary pins the pair.
const (
	guardBudgetWindowSession = "session"
	guardBudgetWindowDaily   = "daily"
	guardBudgetWindowWeekly  = "weekly"
	guardBudgetWindowMonthly = "monthly"
)

// guardBudgetRowTokens is the row's billable token count under the SAME rule
// the node-wide token read applies: input + output, with a row carrying a
// negative counter contributing nothing rather than subtracting. Cache reads
// and cache creation are excluded because that is byte-for-byte what the org
// server counts (see guardbudgettokens.go's header); a node that counted them
// would breach a cap the org considers unbreached.
func guardBudgetRowTokens(r guardBudgetSpendRow) int64 {
	if r.inputTokens < 0 || r.outputTokens < 0 {
		return 0
	}
	return r.inputTokens + r.outputTokens
}

// add folds one row into every bucket it belongs to.
func (s *subjectSpend) add(r guardBudgetSpendRow, usd float64, sessionID, day, week, month string) {
	if s == nil {
		return
	}
	if sessionID != "" && r.sessionID == sessionID {
		if r.tool != "" {
			s.sessionTools[s.subjectID(guardBudgetSubjectTool, r.tool)] = struct{}{}
		}
		if r.model != "" {
			s.sessionModels[s.subjectID(guardBudgetSubjectModel, r.model)] = struct{}{}
		}
	}
	windows := subjectWindowsOf(r, sessionID, day, week, month)
	if len(windows) == 0 {
		return
	}
	tokens := guardBudgetRowTokens(r)
	for _, subject := range []struct{ kind, id string }{
		{guardBudgetSubjectTool, r.tool},
		{guardBudgetSubjectModel, r.model},
	} {
		id := s.subjectID(subject.kind, subject.id)
		if id == "" {
			// A proxy turn outside every session names no tool, and a row
			// with no model names no model. Neither is attributed to a
			// subject: a cap must never be measured against usage that
			// merely might belong to it.
			continue
		}
		for _, w := range windows {
			key := subjectWindowKey{window: w, kind: subject.kind, id: id}
			entry := s.buckets[key]
			entry.usd += usd
			entry.tokens += tokens
			s.buckets[key] = entry
		}
	}
}

// Subject kind vocabulary, mirroring orgcontract.BudgetSubject*.
const (
	guardBudgetSubjectTool  = "tool"
	guardBudgetSubjectModel = "model"
)

// fold resolves every bucket to one number per (kind, id, window) and returns
// the two maps plus the unambiguous session tool.
func (s *subjectSpend) fold() (byTool, byModel map[string]GuardBudgetSubjectWindows, sessionTool, sessionModel string) {
	if s == nil || len(s.buckets) == 0 {
		return nil, nil, s.resolvedSessionTool(), s.resolvedSessionModel()
	}
	byTool = map[string]GuardBudgetSubjectWindows{}
	byModel = map[string]GuardBudgetSubjectWindows{}
	for key, entry := range s.buckets {
		dst := byTool
		if key.kind == guardBudgetSubjectModel {
			dst = byModel
		}
		windows := dst[key.id]
		addSubjectWindow(&windows, key.window, entry.usd, entry.tokens)
		dst[key.id] = windows
	}
	if len(byTool) == 0 {
		byTool = nil
	}
	if len(byModel) == 0 {
		byModel = nil
	}
	return byTool, byModel, s.resolvedSessionTool(), s.resolvedSessionModel()
}

// resolvedSessionTool returns the session's tool only when the evidence is
// unanimous.
func (s *subjectSpend) resolvedSessionTool() string {
	if s == nil {
		return ""
	}
	return onlyMember(s.sessionTools)
}

// resolvedSessionModel is resolvedSessionTool's sibling. A session that used
// two models resolves to neither: a per-model cap must never be measured
// against a session whose rows belong to a different model.
//
// "Two models" is judged on the RESOLVED identity, so a session that names
// `gpt-5` on one turn and `gpt-5-20260501` on the next is ONE model and
// resolves — which is what a per-model cap means by the question, and what the
// unresolved comparison used to answer "ambiguous" to.
func (s *subjectSpend) resolvedSessionModel() string {
	if s == nil {
		return ""
	}
	return onlyMember(s.sessionModels)
}

// onlyMember returns the single member of a set, or "" for any other size.
func onlyMember(set map[string]struct{}) string {
	if len(set) != 1 {
		return ""
	}
	for v := range set {
		return v
	}
	return ""
}

// addSubjectWindow accumulates one window's amounts. A table-shaped switch so a
// new window is a case, not a new struct.
func addSubjectWindow(dst *GuardBudgetSubjectWindows, window string, usd float64, tokens int64) {
	switch window {
	case guardBudgetWindowSession:
		dst.SessionUSD += usd
		dst.SessionTokens += tokens
	case guardBudgetWindowDaily:
		dst.DailyUSD += usd
		dst.DailyTokens += tokens
	case guardBudgetWindowWeekly:
		dst.WeeklyUSD += usd
		dst.WeeklyTokens += tokens
	case guardBudgetWindowMonthly:
		dst.MonthlyUSD += usd
		dst.MonthlyTokens += tokens
	}
}

// normalizeGuardBudgetSubject folds a captured tool/model id onto the spelling
// a cap is compared in: trimmed, ASCII-lowered. It must stay identical to
// guard.NormalizeBudgetSubjectID — the pair is pinned by the store test.
func normalizeGuardBudgetSubject(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// guardBudgetSpendPricedSQL returns the GuardBudgetSpendPriced statement for
// one read mode. It is built from closed constant fragments only; every
// caller value binds through guardBudgetUsageArgs, one set per arm.
func guardBudgetSpendPricedSQL(managed bool) string {
	return guardBudgetSpendPricedSQLWith(managed, false)
}

// guardBudgetSpendPricedSQLWith is guardBudgetSpendPricedSQL with, when path
// is true, two trailing columns: a proxy row's route and authority_source
// stamps (empty on a transcript row), the ledger-of-record rule's path fact.
// GuardBudgetSpendPriced reads them; every other caller of the statement
// keeps the 17-column shape it scans.
func guardBudgetSpendPricedSQLWith(managed, path bool) string {
	proxyPath, transcriptPath := "", ""
	if path {
		proxyPath = `, COALESCE(route, ''), COALESCE(authority_source, '')`
		transcriptPath = `, '', ''`
	}
	return `
		SELECT 0 AS source, COALESCE(session_id, ''), timestamp,
		       COALESCE((SELECT s.tool FROM sessions s WHERE s.id = api_turns.session_id), ''),
		       COALESCE(model, ''), COALESCE(input_tokens, 0),
		       ` + spendverdict.ProxyOutputOf("api_turns") + `, COALESCE(cache_read_tokens, 0),
		       COALESCE(cache_creation_tokens, 0),
		       COALESCE(cache_creation_1h_tokens, 0),
		       ` + spendverdict.ProxyReasoningOf("api_turns") + `,
		       COALESCE(web_search_requests, 0), COALESCE(cost_usd, 0),
		       COALESCE(fast, 0), ` + spendverdict.ProxyInheritedFastOf("api_turns") + `,
		       input_tokens IS NULL OR output_tokens IS NULL OR
		       cache_read_tokens IS NULL OR cache_creation_tokens IS NULL,
		       0` + proxyPath + `
		  FROM api_turns` + guardBudgetUsageWhere(managed, "api_turns", spendverdict.GuardCountedProxyRowOf("api_turns")) + `
		 UNION ALL
		SELECT 1 AS source, COALESCE(session_id, ''), timestamp,
		       COALESCE(tool, ''),
		       COALESCE(model, ''), COALESCE(input_tokens, 0),
		       COALESCE(output_tokens, 0), COALESCE(cache_read_tokens, 0),
		       COALESCE(cache_creation_tokens, 0),
		       COALESCE(cache_creation_1h_tokens, 0),
		       COALESCE(reasoning_tokens, 0),
		       COALESCE(web_search_requests, 0),
		       COALESCE(estimated_cost_usd, 0), COALESCE(fast, 0), 0,
		       input_tokens IS NULL OR output_tokens IS NULL OR
		       cache_read_tokens IS NULL OR cache_creation_tokens IS NULL OR
		       reasoning_tokens IS NULL,
		       COALESCE(reliability, '') NOT IN ('accurate', 'approximate') OR
		       source NOT IN ('jsonl', 'otel', 'hook', 'proxy')` + transcriptPath + `
		  FROM token_usage` + guardBudgetUsageWhere(managed, "token_usage", spendverdict.CountedTokenRow("token_usage"))
}
