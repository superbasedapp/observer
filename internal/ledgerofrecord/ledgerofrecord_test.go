package ledgerofrecord

import (
	"math/rand"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// TestLedgerOfRecordRules pins the rule table: one case per row, plus the
// cross-product the rows must not let fall through to the wrong answer.
func TestLedgerOfRecordRules(t *testing.T) {
	cases := []struct {
		name string
		cap  CapFacts
		turn TurnFacts
		want Decision
	}{
		{
			"row 1: gateway turn, gateway-enforced cap",
			CapFacts{GatewayEnforced: true},
			TurnFacts{Path: PathGateway},
			Decision{Ledger: LedgerGateway, Rule: "gateway-path"},
		},
		{
			"row 2: cap the gateway does not enforce counts the gateway turn on the node",
			CapFacts{},
			TurnFacts{Path: PathGateway},
			Decision{Ledger: LedgerNode, Rule: "cap-not-gateway"},
		},
		{
			"row 2: cap the gateway does not enforce, direct turn",
			CapFacts{},
			TurnFacts{Path: PathNode},
			Decision{Ledger: LedgerNode, Rule: "cap-not-gateway"},
		},
		{
			"row 2: cap the gateway does not enforce, unknown turn is not flagged",
			CapFacts{},
			TurnFacts{Path: PathUnknown},
			Decision{Ledger: LedgerNode, Rule: "cap-not-gateway"},
		},
		{
			"row 3: direct turn, gateway-enforced cap",
			CapFacts{GatewayEnforced: true},
			TurnFacts{Path: PathNode},
			Decision{Ledger: LedgerNode, Rule: "node-path"},
		},
		{
			"row 4: unknown path is counted by the node and reported",
			CapFacts{GatewayEnforced: true},
			TurnFacts{Path: PathUnknown},
			Decision{Ledger: LedgerNode, Unclassified: true, Rule: "unknown-path"},
		},
		{
			"row 4: an unrecognised path is treated as unknown",
			CapFacts{GatewayEnforced: true},
			TurnFacts{Path: "bogus"},
			Decision{Ledger: LedgerNode, Unclassified: true, Rule: "unknown-path"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Decide(tc.cap, tc.turn); got != tc.want {
				t.Fatalf("Decide = %+v, want %+v", got, tc.want)
			}
		})
	}
	if len(rules) != 4 {
		t.Fatalf("rule table has %d rows; add a test case for every new row", len(rules))
	}
}

// TestClassifyTurnRules pins the path classification table, one case per row.
func TestClassifyTurnRules(t *testing.T) {
	cases := []struct {
		name      string
		proxy     bool
		route     string
		authority string
		want      Path
	}{
		{"no proxy row: transcript only", false, "", "", PathUnknown},
		{"no proxy row ignores stamps", false, "gateway", "gateway", PathUnknown},
		{"gateway authority, gateway route", true, "gateway", "gateway", PathGateway},
		{"gateway authority, fallback rung", true, "fallback", "gateway", PathGateway},
		{"gateway authority, stamps case-folded", true, " Gateway ", "GATEWAY", PathGateway},
		{"gateway authority but direct route is not a gateway turn", true, "direct", "gateway", PathNode},
		{"node authority", true, "direct", "node", PathNode},
		{"empty stamps (pre-095 row) are direct", true, "", "", PathNode},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyTurn(tc.proxy, tc.route, tc.authority); got != tc.want {
				t.Fatalf("ClassifyTurn = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestGatewayWindowForPeriods pins the period table, one case per row.
func TestGatewayWindowForPeriods(t *testing.T) {
	cases := []struct {
		period string
		window string
		ok     bool
	}{
		{orgcontract.BudgetPolicyPeriodCalendarDay, GatewayWindowDaily, true},
		{orgcontract.BudgetPolicyPeriodCalendarMonth, GatewayWindowMonthly, true},
		{orgcontract.BudgetPolicyPeriodRolling30d, "", false},
		{"weekly", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		w, ok := GatewayWindowFor(tc.period)
		if w != tc.window || ok != tc.ok {
			t.Fatalf("GatewayWindowFor(%q) = %q, %v; want %q, %v", tc.period, w, ok, tc.window, tc.ok)
		}
	}
	for _, w := range []string{GatewayWindowDaily, GatewayWindowMonthly} {
		p, ok := PeriodForGatewayWindow(w)
		back, ok2 := GatewayWindowFor(p)
		if !ok || !ok2 || back != w {
			t.Fatalf("PeriodForGatewayWindow(%q) = %q, %v; not the inverse", w, p, ok)
		}
	}
	if _, ok := PeriodForGatewayWindow("weekly"); ok {
		t.Fatal("a gateway-only window has no node period")
	}
	if _, ok := PeriodForGatewayWindow(""); ok {
		t.Fatal("the empty window has no node period")
	}
	for _, r := range periodWindowRules {
		if r.window == "" && r.reason == "" {
			t.Fatalf("period %q maps to no gateway window without a reason", r.period)
		}
	}
}

func TestComposeNodeAndGateway(t *testing.T) {
	own := NodeTally{USD: 10, Tokens: 1000, GatewayUSD: 4, GatewayTokens: 400, GatewayAfterFigureUSD: 1, GatewayAfterFigureTokens: 100}
	if usd, tok := ComposeNode(own, GatewayFigure{}); usd != 10 || tok != 1000 {
		t.Fatalf("unapplied figure must keep today's comparison, got %v %v", usd, tok)
	}
	usd, tok := ComposeNode(own, GatewayFigure{Applied: true, CommittedUSDMicros: 7_500_000, CommittedTokens: 700})
	if usd != 10-4+7.5+1 || tok != 1000-400+700+100 {
		t.Fatalf("ComposeNode = %v %v", usd, tok)
	}
	// A tally whose gateway part exceeds the whole (a race between two reads)
	// never goes negative.
	if usd, tok := ComposeNode(NodeTally{USD: 1, GatewayUSD: 3, GatewayTokens: 5}, GatewayFigure{Applied: true}); usd != 0 || tok != 0 {
		t.Fatalf("negative own part must clamp to 0, got %v %v", usd, tok)
	}
	if m, tk := ComposeGateway(2_000_000, 20, NodeOffset{USDMicros: 3_000_000, Tokens: 30}); m != 5_000_000 || tk != 50 {
		t.Fatalf("ComposeGateway = %v %v", m, tk)
	}
	if m, tk := ComposeGateway(-1, -1, NodeOffset{USDMicros: -5, Tokens: -5}); m != 0 || tk != 0 {
		t.Fatalf("ComposeGateway must clamp negatives, got %v %v", m, tk)
	}
	if USDToMicros(1.2345675) != 1_234_568 || USDToMicros(-1) != 0 || MicrosToUSD(2_500_000) != 2.5 {
		t.Fatal("micro-dollar conversion")
	}
}

func TestGatewayFigureFreshness(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	maxAge := GatewayFigureMaxAge(120 * time.Second)
	if maxAge != 5*time.Minute {
		t.Fatalf("max age = %v", maxAge)
	}
	if GatewayFigureMaxAge(0) != maxAge {
		t.Fatal("a non-positive poll interval must fall back to the default cadence")
	}
	cases := []struct {
		asOf string
		want bool
	}{
		{"", false},
		{"yesterday", false},
		{now.Add(-4 * time.Minute).Format(time.RFC3339), true},
		{now.Add(-6 * time.Minute).Format(time.RFC3339), false},
		{now.Add(4 * time.Minute).Format(time.RFC3339), true},
		{now.Add(10 * time.Minute).Format(time.RFC3339), false},
	}
	for _, tc := range cases {
		if got := GatewayFigureFresh(tc.asOf, maxAge, now); got != tc.want {
			t.Fatalf("GatewayFigureFresh(%q) = %v, want %v", tc.asOf, got, tc.want)
		}
	}
	c := orgcontract.BudgetPolicyCap{
		GatewayLedger: true, GatewayCommittedUSDMicros: 5, GatewayCommittedTokens: 6,
		GatewayCommittedAsOf: now.Format(time.RFC3339),
	}
	if f := FigureFor(c, maxAge, now); !f.Applied || f.CommittedUSDMicros != 5 || f.CommittedTokens != 6 {
		t.Fatalf("FigureFor = %+v", f)
	}
	c.GatewayLedger = false
	if f := FigureFor(c, maxAge, now); f.Applied {
		t.Fatal("a cap the gateway does not enforce never applies a figure")
	}
	c.GatewayLedger, c.GatewayCommittedAsOf = true, ""
	if f := FigureFor(c, maxAge, now); f.Applied {
		t.Fatal("an undated figure is stale")
	}
}

// TestPublishedFigureAtTied pins review D2's tie: a figure stale at now stays
// applied when it was fresh at the instant the baseline beside it was
// composed, and only then.
func TestPublishedFigureAtTied(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	maxAge := GatewayFigureMaxAge(0) // 5 minutes
	stale := PublishedFigure{GatewayLedger: true, USDMicros: 7, AsOf: now.Add(-10 * time.Minute).Format(time.RFC3339)}
	cases := []struct {
		name       string
		fig        PublishedFigure
		baselineAt time.Time
		want       bool
	}{
		{"stale, no baseline composed", stale, time.Time{}, false},
		{"stale now, fresh when its baseline was composed", stale, now.Add(-8 * time.Minute), true},
		{"stale at the baseline's composition too", stale, now.Add(-time.Minute), false},
		{"fresh now needs no tie", PublishedFigure{GatewayLedger: true, AsOf: now.Add(-time.Minute).Format(time.RFC3339)}, time.Time{}, true},
		{"a cap the gateway does not enforce never applies", PublishedFigure{AsOf: now.Format(time.RFC3339)}, now, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.fig.AtTied(maxAge, now, tc.baselineAt); got.Applied != tc.want {
				t.Fatalf("AtTied = %+v, want applied %v", got, tc.want)
			}
		})
	}
	if f := stale.AtTied(maxAge, now, now.Add(-8*time.Minute)); f.CommittedUSDMicros != 7 {
		t.Fatalf("a tied figure carries its amount, got %+v", f)
	}
}

// TestWindowFiguresWithin: a figure dated before its window's start (the
// previous calendar day or month) is dropped; one inside it is kept.
func TestWindowFiguresWithin(t *testing.T) {
	dayStart := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	monthStart := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	w := WindowFigures{
		Daily:   PublishedFigure{GatewayLedger: true, USDMicros: 1, AsOf: dayStart.Add(-time.Minute).Format(time.RFC3339)},
		Monthly: PublishedFigure{GatewayLedger: true, USDMicros: 2, AsOf: dayStart.Add(-time.Minute).Format(time.RFC3339)},
	}
	got := w.Within(dayStart, monthStart)
	if got.Daily.GatewayLedger || !got.Monthly.GatewayLedger || got.Monthly.USDMicros != 2 {
		t.Fatalf("Within = %+v; want yesterday's daily figure dropped and this month's kept", got)
	}
	if got := w.Within(dayStart.Add(-time.Hour), monthStart); !got.Daily.GatewayLedger {
		t.Fatalf("a figure inside its window was dropped: %+v", got)
	}
	undated := WindowFigures{Daily: PublishedFigure{GatewayLedger: true}}
	if got := undated.Within(dayStart, monthStart); !got.Daily.GatewayLedger {
		t.Fatal("an undated figure is left to the freshness rule, not dropped here")
	}
}

func TestStalenessBound(t *testing.T) {
	if b := StalenessBound(1, 1, 0, 0); b != 0 {
		t.Fatalf("zero delays give a zero bound, got %v", b)
	}
	if b := StalenessBound(0.01, 0.02, 120*time.Second, 180*time.Second); b != 0.01*180+0.02*120 {
		t.Fatalf("bound = %v", b)
	}
}

// sim is a two-path model of one developer and one cap: a node chokepoint that
// sees its own captured turns and the gateway figure from its last poll, and a
// gateway chokepoint that sees its own ledger and the node offset from its
// last materialization. It is driven by the package's own composition
// functions, so the property below is a property of ComposeNode and
// ComposeGateway as the store, the guard and the gateway reserve use them.
type sim struct {
	capUSD float64
	// truth
	nodeDirect float64 // node proxy -> provider
	viaNodeGW  float64 // node proxy -> gateway -> provider
	directGW   float64 // tool -> gateway (bypasses the node proxy)
	// what the gateway ledger holds
	gwLedgerMicros int64
	// views
	figureMicros  int64   // node's copy of the gateway committed amount
	gwAtFigure    float64 // viaNodeGW when the figure was read (the node's own turns "before as-of")
	offsetMicros  int64   // gateway's copy of the node offset
	oneLedger     bool    // false: the pre-fix composition (each ledger alone)
	maxUnseen     float64 // largest amount a deciding side could not see
	transcriptsGW bool    // directGW is also captured by the node as transcript-only (rule 4)
}

func (s *sim) total() float64 { return s.nodeDirect + s.viaNodeGW + s.directGW }

// nodeView is what the node compares: its own tally composed with the figure.
func (s *sim) nodeView() float64 {
	own := NodeTally{USD: s.nodeDirect + s.viaNodeGW, GatewayUSD: s.viaNodeGW, GatewayAfterFigureUSD: s.viaNodeGW - s.gwAtFigure}
	if s.transcriptsGW {
		own.USD += s.directGW // unknown path: the node counts it
	}
	if !s.oneLedger {
		return own.USD
	}
	usd, _ := ComposeNode(own, GatewayFigure{Applied: true, CommittedUSDMicros: s.figureMicros})
	return usd
}

// gatewayView is what the gateway compares.
func (s *sim) gatewayView() float64 {
	if !s.oneLedger {
		return MicrosToUSD(s.gwLedgerMicros)
	}
	m, _ := ComposeGateway(s.gwLedgerMicros, 0, NodeOffset{USDMicros: s.offsetMicros})
	return MicrosToUSD(m)
}

func (s *sim) noteUnseen(view float64) {
	if u := s.total() - view; u > s.maxUnseen {
		s.maxUnseen = u
	}
}

// admits mirrors a hard cap: admit while committed + cost stays within the cap.
func (s *sim) admits(view, cost float64) bool { return view+cost <= s.capUSD+1e-9 }

func (s *sim) step(r *rand.Rand) {
	cost := float64(1+r.Intn(50)) / 100 // $0.01 .. $0.50
	switch r.Intn(5) {
	case 0: // a direct node turn: the node decides alone
		v := s.nodeView()
		if s.admits(v, cost) {
			s.noteUnseen(v)
			s.nodeDirect += cost
		}
	case 1: // a gateway turn through the node proxy: both chokepoints decide
		nv, gv := s.nodeView(), s.gatewayView()
		if s.admits(nv, cost) && s.admits(gv, cost) {
			s.noteUnseen(nv)
			s.noteUnseen(gv)
			s.viaNodeGW += cost
			s.gwLedgerMicros += USDToMicros(cost)
		}
	case 2: // a tool pointed straight at the gateway: the gateway decides alone
		gv := s.gatewayView()
		if s.admits(gv, cost) {
			s.noteUnseen(gv)
			s.directGW += cost
			s.gwLedgerMicros += USDToMicros(cost)
		}
	case 3: // the node polls the rail: a fresh gateway figure
		s.figureMicros, s.gwAtFigure = s.gwLedgerMicros, s.viaNodeGW
	case 4: // the gateway's offset job materializes the node's pushed spend
		off := s.nodeDirect
		if s.transcriptsGW {
			off += s.directGW // rule 4 on the gateway side: counted again, conservatively
		}
		s.offsetMicros = USDToMicros(off)
	}
}

// TestOneAllowanceAcrossBothPaths is the property: across random interleavings
// of node, gateway-through-node and direct-to-gateway spend on one cap, the
// total never exceeds the cap by more than what a deciding side could not see
// at the moment it admitted (the staleness bound), and with both sides synced
// before every decision it never exceeds the cap at all. The same model with
// the pre-fix composition reaches far past one allowance, so the property has
// teeth.
func TestOneAllowanceAcrossBothPaths(t *testing.T) {
	const capUSD = 20.0
	for seed := int64(1); seed <= 300; seed++ {
		for _, transcripts := range []bool{false, true} {
			r := rand.New(rand.NewSource(seed))
			s := &sim{capUSD: capUSD, oneLedger: true, transcriptsGW: transcripts}
			for i := 0; i < 2000; i++ {
				s.step(r)
			}
			if s.total() > capUSD+s.maxUnseen+1e-6 {
				t.Fatalf("seed %d transcripts=%v: spent %.2f against cap %.2f with staleness %.2f",
					seed, transcripts, s.total(), capUSD, s.maxUnseen)
			}
			// Synced: every decision sees the other side's current tally.
			r = rand.New(rand.NewSource(seed))
			z := &sim{capUSD: capUSD, oneLedger: true, transcriptsGW: transcripts}
			for i := 0; i < 2000; i++ {
				z.step(r)
				z.figureMicros, z.gwAtFigure = z.gwLedgerMicros, z.viaNodeGW
				off := z.nodeDirect
				if transcripts {
					off += z.directGW
				}
				z.offsetMicros = USDToMicros(off)
			}
			if z.total() > capUSD+1e-6 {
				t.Fatalf("seed %d transcripts=%v: synced spend %.4f exceeds the cap %.2f", seed, transcripts, z.total(), capUSD)
			}
		}
	}

	// Teeth: the two-ledger composition lets one developer spend well past
	// one allowance.
	worst := 0.0
	for seed := int64(1); seed <= 50; seed++ {
		r := rand.New(rand.NewSource(seed))
		s := &sim{capUSD: capUSD}
		for i := 0; i < 2000; i++ {
			s.step(r)
		}
		if s.total() > worst {
			worst = s.total()
		}
	}
	if worst < 1.5*capUSD {
		t.Fatalf("the two-ledger model reached only %.2f; the property test has no teeth", worst)
	}
}

func TestWindowFiguresOf(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	early, late := now.Add(-2*time.Minute).Format(time.RFC3339), now.Add(-time.Minute).Format(time.RFC3339)
	caps := []orgcontract.BudgetPolicyCap{
		{
			Period: orgcontract.BudgetPolicyPeriodCalendarDay, Subject: &orgcontract.BudgetSubject{Kind: "tool", ID: "x"},
			GatewayLedger: true, GatewayCommittedUSDMicros: 99, GatewayCommittedAsOf: early,
		},
		{Period: orgcontract.BudgetPolicyPeriodCalendarDay, GatewayLedger: true, GatewayCommittedUSDMicros: 1, GatewayCommittedTokens: 2, GatewayCommittedAsOf: late},
		{Period: orgcontract.BudgetPolicyPeriodCalendarMonth, GatewayLedger: true, GatewayCommittedUSDMicros: 3, GatewayCommittedAsOf: early},
		{Period: orgcontract.BudgetPolicyPeriodRolling30d, GatewayLedger: true, GatewayCommittedUSDMicros: 7, GatewayCommittedAsOf: early},
	}
	w := WindowFiguresOf(caps)
	if w.Daily.USDMicros != 1 || w.Daily.Tokens != 2 || w.Monthly.USDMicros != 3 {
		t.Fatalf("WindowFiguresOf = %+v; a subject cap and a rolling cap carry no window figure", w)
	}
	if !w.Any() || !w.Cutoff().Equal(now.Add(-2*time.Minute)) {
		t.Fatalf("Cutoff = %v, want the earliest as-of", w.Cutoff())
	}
	if f := w.Daily.At(GatewayFigureMaxAge(0), now); !f.Applied || f.CommittedUSDMicros != 1 {
		t.Fatalf("Daily.At = %+v", f)
	}
	if f := w.Daily.At(GatewayFigureMaxAge(0), now.Add(time.Hour)); f.Applied {
		t.Fatal("a stale figure is not applied")
	}
	none := WindowFiguresOf(nil)
	if none.Any() || !none.Cutoff().IsZero() {
		t.Fatalf("no caps -> no figures, got %+v", none)
	}
	onlyMonthly := WindowFigures{Monthly: PublishedFigure{GatewayLedger: true, AsOf: late}}
	if !onlyMonthly.Cutoff().Equal(now.Add(-time.Minute)) {
		t.Fatalf("single-figure cutoff = %v", onlyMonthly.Cutoff())
	}
}
