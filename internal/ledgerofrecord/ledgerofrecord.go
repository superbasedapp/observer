package ledgerofrecord

import (
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// Path is how a turn reached its provider: the one fact the rule reads about a
// turn.
type Path string

const (
	// PathGateway is a turn the node proxy forwarded to the org's AI gateway
	// (api_turns.authority_source = "gateway", the proxy's stampRoute). The
	// gateway reserved it in gw_reservation before forwarding.
	PathGateway Path = "gateway"
	// PathNode is a turn the node proxy forwarded straight to a provider.
	PathNode Path = "node"
	// PathUnknown is a turn with no path fact: a transcript row
	// (token_usage) with no proxy twin. The tool may have called a provider
	// or the gateway directly; nothing on the node says which.
	PathUnknown Path = "unknown"
)

// Ledger names the tally that records a turn's spend for one cap.
type Ledger string

const (
	// LedgerGateway is the gateway's reservation ledger (gw_reservation and
	// its window totals).
	LedgerGateway Ledger = "gateway"
	// LedgerNode is the node's own tally (store.GuardBudgetSpendPriced).
	LedgerNode Ledger = "node"
)

// CapFacts is what the rule needs to know about one cap.
type CapFacts struct {
	// GatewayEnforced is true when the gateway enforces this cap: the budget
	// row is projected into gw_budget_cap and its period has a gateway window
	// (GatewayWindowFor). On the node it is the signed rail's
	// BudgetPolicyCap.GatewayLedger.
	GatewayEnforced bool
}

// TurnFacts is what the rule needs to know about one turn.
type TurnFacts struct {
	Path Path
}

// Decision is the rule's answer for one (cap, turn).
type Decision struct {
	// Ledger records the turn's spend for the cap.
	Ledger Ledger
	// Unclassified is true when the turn's path is unknown and the node
	// counted it on the conservative side (rule 4). It is reported, never
	// silently folded in.
	Unclassified bool
	// Rule names the table row that decided, for tests and logs.
	Rule string
}

// rule is one row of the ledger-of-record table.
type rule struct {
	name string
	when func(CapFacts, TurnFacts) bool
	out  Decision
}

// rules is the ordered ledger-of-record table (CLAUDE.md #5). Walked top-down;
// the first row whose predicate holds decides. The last row matches
// everything, so Decide is total.
//
// Order is load-bearing:
//   - "gateway-path" is asked first, and only for a cap the gateway enforces:
//     a turn the gateway reserved is in the gateway's ledger, so counting it on
//     the node as well is the double count this lane removes.
//   - "cap-not-gateway" comes before the per-path rows: a cap the gateway
//     does not enforce has no gateway ledger to defer to, so the node counts
//     every turn it captured for it, the gateway turn included (today's
//     behaviour for such caps).
//   - "node-path" then records a direct turn on the node.
//   - "unknown-path" is the fall-through: no path fact, so the node counts it
//     (it can only make the node refuse earlier) and reports it.
var rules = []rule{
	{
		name: "gateway-path",
		when: func(c CapFacts, t TurnFacts) bool { return c.GatewayEnforced && t.Path == PathGateway },
		out:  Decision{Ledger: LedgerGateway},
	},
	{
		name: "cap-not-gateway",
		when: func(c CapFacts, _ TurnFacts) bool { return !c.GatewayEnforced },
		out:  Decision{Ledger: LedgerNode},
	},
	{
		name: "node-path",
		when: func(_ CapFacts, t TurnFacts) bool { return t.Path == PathNode },
		out:  Decision{Ledger: LedgerNode},
	},
	{
		name: "unknown-path",
		when: func(CapFacts, TurnFacts) bool { return true },
		out:  Decision{Ledger: LedgerNode, Unclassified: true},
	},
}

// Decide returns which ledger records turn t's spend for cap c.
func Decide(c CapFacts, t TurnFacts) Decision {
	for _, r := range rules {
		if r.when(c, t) {
			d := r.out
			d.Rule = r.name
			return d
		}
	}
	// Unreachable: the last row matches everything.
	return Decision{Ledger: LedgerNode, Unclassified: true, Rule: "unknown-path"}
}

// The node proxy's per-turn authority stamps (models.TurnRoute* and
// models.TurnAuthority*), re-declared because this package must not reach
// internal/models' dependency graph. Pinned against models by the store test
// that classifies real rows (TestNodeExcludesGatewayRoutedTurns).
const (
	routeDirect      = "direct"
	authorityGateway = "gateway"
)

// classifyRule is one row of the path classification table.
type classifyRule struct {
	name string
	when func(hasProxyRow bool, route, authority string) bool
	path Path
}

// classifyRules maps a captured row's facts onto a Path. A proxy row stamped
// gateway authority went to the gateway, unless its route says it went
// direct: the proxy stamps authority from the route it resolved, and a future
// fallback relabel that walks to a direct provider must not be read as a
// gateway turn (the gateway never reserved it). Every other proxy row is a
// direct turn; a row with no proxy twin has no path fact.
var classifyRules = []classifyRule{
	{
		name: "no-proxy-row",
		when: func(hasProxyRow bool, _, _ string) bool { return !hasProxyRow },
		path: PathUnknown,
	},
	{
		name: "gateway-authority",
		when: func(_ bool, route, authority string) bool {
			return norm(authority) == authorityGateway && norm(route) != routeDirect
		},
		path: PathGateway,
	},
	{
		name: "direct",
		when: func(bool, string, string) bool { return true },
		path: PathNode,
	},
}

// ClassifyTurn returns the Path of one captured turn from the facts the node
// stores: whether it has a proxy (api_turns) row, and that row's route and
// authority_source stamps.
func ClassifyTurn(hasProxyRow bool, route, authority string) Path {
	for _, r := range classifyRules {
		if r.when(hasProxyRow, route, authority) {
			return r.path
		}
	}
	return PathUnknown
}

// GatewayAuthorityValue is the api_turns.authority_source value that marks a
// gateway-recorded proxy row, and GatewayRouteExcluded the route value that
// overrides it. Exported for the store's SQL predicate, so the SQL and
// ClassifyTurn read one pair of constants.
const (
	GatewayAuthorityValue = authorityGateway
	GatewayRouteExcluded  = routeDirect
)

func norm(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Gateway window vocabulary (aigateway.WindowDaily / WindowMonthly),
// re-declared because this package must stay off the gateway's graph; pinned
// by the rail handler's test against aigateway.
const (
	GatewayWindowDaily   = "daily"
	GatewayWindowMonthly = "monthly"
)

// periodWindowRule maps one node rail period onto the gateway window that
// enforces the same interval.
type periodWindowRule struct {
	period string
	window string
	reason string
}

// periodWindowRules is the total table from the node rail's period vocabulary
// to the gateway's windows. A period with no gateway window (rolling_30d: the
// gateway has calendar windows only at this base) maps to "", so a cap of that
// period is never gateway-enforced and the node keeps counting every turn for
// it (rule "cap-not-gateway").
var periodWindowRules = []periodWindowRule{
	{period: orgcontract.BudgetPolicyPeriodCalendarDay, window: GatewayWindowDaily},
	{period: orgcontract.BudgetPolicyPeriodCalendarMonth, window: GatewayWindowMonthly},
	{
		period: orgcontract.BudgetPolicyPeriodRolling30d,
		reason: "the gateway has no rolling 30-day window, and the node keeps rolling_30d report-only (ruling R7)",
	},
}

// GatewayWindowFor returns the gateway window kind that enforces the same
// interval as a node rail period, or ok=false when there is none.
func GatewayWindowFor(period string) (window string, ok bool) {
	for _, r := range periodWindowRules {
		if r.period == period {
			return r.window, r.window != ""
		}
	}
	return "", false
}

// PeriodForGatewayWindow is GatewayWindowFor's inverse: the node rail period
// whose interval a gateway window enforces, or ok=false for a gateway-only
// window (contract C-2).
func PeriodForGatewayWindow(window string) (period string, ok bool) {
	for _, r := range periodWindowRules {
		if r.window != "" && r.window == window {
			return r.period, true
		}
	}
	return "", false
}

// NodeTally is the node's own tally for one window, split by the rule: the
// whole tally, the part of it the gateway also recorded (PathGateway turns),
// and the part of THAT which the node captured after the gateway figure was
// read.
type NodeTally struct {
	USD           float64
	Tokens        int64
	GatewayUSD    float64
	GatewayTokens int64
	// GatewayAfterFigureUSD / GatewayAfterFigureTokens are this node's own
	// gateway-recorded turns stamped after the figure's as-of time. The
	// figure cannot contain them yet, and the node can see them, so they are
	// added back rather than left inside the staleness bound. A turn that
	// started before the read and finished after it is in both (the gateway
	// held its worst case): the conservative side.
	GatewayAfterFigureUSD    float64
	GatewayAfterFigureTokens int64
}

// GatewayFigure is the gateway's committed amount (settled plus held) for one
// cap in its current window, as the signed rail body carried it, and whether
// the node applies it.
type GatewayFigure struct {
	// Applied is true when the cap is gateway-enforced and the figure is
	// fresh (GatewayFigureFresh). Only then may the node remove its
	// gateway-recorded turns: removing them without adding the figure would
	// under-count.
	Applied bool
	// CommittedUSDMicros / CommittedTokens are the gateway's settled plus
	// held amounts, integer micro-dollars as the gateway ledger keeps them.
	CommittedUSDMicros int64
	CommittedTokens    int64
}

// ComposeNode returns the spend the node compares against a cap for one
// window: its own non-gateway spend, plus the gateway's committed amount, plus
// its own gateway turns captured after the figure was read, when the figure
// applies; otherwise its whole own tally (today's comparison). Never negative.
func ComposeNode(own NodeTally, gw GatewayFigure) (usd float64, tokens int64) {
	if !gw.Applied {
		return own.USD, own.Tokens
	}
	usd = own.USD - own.GatewayUSD
	if usd < 0 {
		usd = 0
	}
	tokens = own.Tokens - own.GatewayTokens
	if tokens < 0 {
		tokens = 0
	}
	after := own.GatewayAfterFigureUSD
	if after < 0 {
		after = 0
	}
	return usd + MicrosToUSD(gw.CommittedUSDMicros) + after,
		tokens + nonNeg(gw.CommittedTokens) + nonNeg(own.GatewayAfterFigureTokens)
}

// NodeOffset is a member's node-recorded spend that the gateway did NOT
// record, for one gateway cap window, as the offset job materialized it.
type NodeOffset struct {
	USDMicros int64
	Tokens    int64
}

// ComposeGateway returns the committed amount the gateway compares against a
// cap: its own committed amount (settled plus held) plus the member's
// node-recorded offset. Both sides are integer micro-dollars.
func ComposeGateway(committedUSDMicros, committedTokens int64, off NodeOffset) (usdMicros, tokens int64) {
	return nonNeg(committedUSDMicros) + nonNeg(off.USDMicros), nonNeg(committedTokens) + nonNeg(off.Tokens)
}

// MicrosToUSD converts the gateway ledger's integer micro-dollars to dollars.
func MicrosToUSD(micros int64) float64 { return float64(nonNeg(micros)) / 1e6 }

// USDToMicros converts dollars to integer micro-dollars, rounding half away
// from zero, the way the gateway ledger books them.
func USDToMicros(usd float64) int64 {
	if usd <= 0 {
		return 0
	}
	return int64(usd*1e6 + 0.5)
}

func nonNeg(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

// GatewayFigureMaxAge is how old the rail's gateway figure may be before the
// node stops applying it: two rail polls plus a minute, the same shape as the
// cross-machine baseline's window (orgbudget.BaselineMaxAge). A stale figure
// composes to today's comparison (Applied false), never to a refusal.
func GatewayFigureMaxAge(pollInterval time.Duration) time.Duration {
	if pollInterval <= 0 {
		pollInterval = DefaultRailPollInterval
	}
	return 2*pollInterval + time.Minute
}

// DefaultRailPollInterval mirrors the node's default budget rail cadence
// (the org push interval, 120 s).
const DefaultRailPollInterval = 120 * time.Second

// GatewayFigureFresh reports whether a figure read at asOf (RFC3339) may still
// be applied at now. Empty or unparsable is stale: an undated number cannot be
// shown to be current. A figure dated more than the rail's skew allowance in
// the future is stale too.
func GatewayFigureFresh(asOf string, maxAge time.Duration, now time.Time) bool {
	raw := strings.TrimSpace(asOf)
	if raw == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return false
	}
	if maxAge <= 0 {
		maxAge = GatewayFigureMaxAge(0)
	}
	if now.Sub(t) > maxAge {
		return false
	}
	return t.Sub(now) <= orgcontract.BudgetPolicyMaxSkew
}

// FigureFor resolves the GatewayFigure a node applies for one cap at now.
func FigureFor(c orgcontract.BudgetPolicyCap, maxAge time.Duration, now time.Time) GatewayFigure {
	if !c.GatewayLedger || !GatewayFigureFresh(c.GatewayCommittedAsOf, maxAge, now) {
		return GatewayFigure{}
	}
	return GatewayFigure{
		Applied:            true,
		CommittedUSDMicros: c.GatewayCommittedUSDMicros,
		CommittedTokens:    c.GatewayCommittedTokens,
	}
}

// StalenessBound states the most either path can overshoot one cap by: each
// side sees the other's tally with a delay (the node, the rail poll; the
// gateway, the push and offset-job cadence), and within that delay a path can
// admit spend the other side has not yet counted. The bound is the sum of the
// two paths' spend in the other side's delay window. Zero delays give zero.
func StalenessBound(nodeRateUSDPerSec, gatewayRateUSDPerSec float64, nodeDelay, gatewayDelay time.Duration) float64 {
	a := nodeRateUSDPerSec * gatewayDelay.Seconds() // node spend the gateway has not yet seen
	b := gatewayRateUSDPerSec * nodeDelay.Seconds() // gateway spend the node has not yet seen
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	return a + b
}

// PublishedFigure is one node window's gateway figure as the signed rail body
// carried it, before the freshness check.
type PublishedFigure struct {
	GatewayLedger bool
	USDMicros     int64
	Tokens        int64
	AsOf          string
}

// At resolves the figure the node applies at now (FigureFor's rule): applied
// only when the cap is gateway-enforced and the figure is fresh.
func (p PublishedFigure) At(maxAge time.Duration, now time.Time) GatewayFigure {
	return FigureFor(orgcontract.BudgetPolicyCap{
		GatewayLedger: p.GatewayLedger, GatewayCommittedUSDMicros: p.USDMicros,
		GatewayCommittedTokens: p.Tokens, GatewayCommittedAsOf: p.AsOf,
	}, maxAge, now)
}

// AtTied resolves the figure the node applies at now, tied to the
// cross-machine baseline it was published beside (review D2). The server takes
// the gateway-routed turns this figure holds out of that baseline; the node
// composes the baseline once per rail poll (at baselineAt) and keeps it until
// the next composition, while it judges the figure at each decision. A figure
// that was fresh when the baseline in force was composed therefore stays
// applied while that baseline does: dropping the figure alone would leave the
// stripped baseline with nothing added back. A zero baselineAt is At's rule.
func (p PublishedFigure) AtTied(maxAge time.Duration, now, baselineAt time.Time) GatewayFigure {
	if f := p.At(maxAge, now); f.Applied || baselineAt.IsZero() {
		return f
	}
	return p.At(maxAge, baselineAt)
}

// asOf parses the figure's as-of time; zero when it carries none.
func (p PublishedFigure) asOf() time.Time {
	if !p.GatewayLedger {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(p.AsOf))
	if err != nil {
		return time.Time{}
	}
	return t
}

// WindowFigures are the gateway figures for the two node windows that have a
// gateway twin (GatewayWindowFor): daily (calendar_day) and monthly
// (calendar_month). The session and weekly windows have none.
type WindowFigures struct {
	Daily   PublishedFigure
	Monthly PublishedFigure
}

// WindowFiguresOf reads the figures off a body's caps: the whole-caller cap
// (no subject) of each period. A subject cap never carries a figure.
func WindowFiguresOf(caps []orgcontract.BudgetPolicyCap) WindowFigures {
	var w WindowFigures
	for _, c := range caps {
		if c.Subject != nil {
			continue
		}
		p := PublishedFigure{
			GatewayLedger: c.GatewayLedger, USDMicros: c.GatewayCommittedUSDMicros,
			Tokens: c.GatewayCommittedTokens, AsOf: c.GatewayCommittedAsOf,
		}
		switch c.Period {
		case orgcontract.BudgetPolicyPeriodCalendarDay:
			if !w.Daily.GatewayLedger {
				w.Daily = p
			}
		case orgcontract.BudgetPolicyPeriodCalendarMonth:
			if !w.Monthly.GatewayLedger {
				w.Monthly = p
			}
		}
	}
	return w
}

// Within drops a window's figure dated before that window's start
// (dayStart, monthStart: the node's window starts in the cap's calendar). The
// server read such a figure for the previous calendar day or month, so
// applying it would count the previous window's gateway spend against this one
// in the minutes after the boundary.
func (w WindowFigures) Within(dayStart, monthStart time.Time) WindowFigures {
	if t := w.Daily.asOf(); !t.IsZero() && t.Before(dayStart) {
		w.Daily = PublishedFigure{}
	}
	if t := w.Monthly.asOf(); !t.IsZero() && t.Before(monthStart) {
		w.Monthly = PublishedFigure{}
	}
	return w
}

// Any reports whether either window carries a gateway-enforced figure.
func (w WindowFigures) Any() bool { return w.Daily.GatewayLedger || w.Monthly.GatewayLedger }

// Cutoff is the earliest as-of time among the gateway-enforced figures: the
// store reports the node's gateway turns after it separately
// (NodeTally.GatewayAfterFigure*). Zero when no figure applies.
func (w WindowFigures) Cutoff() time.Time {
	a, b := w.Daily.asOf(), w.Monthly.asOf()
	switch {
	case a.IsZero():
		return b
	case b.IsZero() || a.Before(b):
		return a
	default:
		return b
	}
}
