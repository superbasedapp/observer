package platformassistant

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
	"github.com/marmutapp/superbased-observer/internal/reserve"
)

func enabled() Settings {
	s := Defaults()
	s.Enabled = true
	return s
}

// TestDefaultsAreRulingRFB4 pins the numbers of ruling R-FB-4 and the
// triage's cost check.
func TestDefaultsAreRulingRFB4(t *testing.T) {
	t.Parallel()
	s := Defaults()
	if s.Enabled {
		t.Fatal("the assistant must be off by default")
	}
	if s.Kind != "anthropic" || s.Model != "claude-haiku-5-5" || s.Effort != "high" || s.DefaultAgent != "pi" {
		t.Fatalf("provider = %s/%s/%s/%s", s.Kind, s.Model, s.Effort, s.DefaultAgent)
	}
	if s.QuestionsPerMonth != 20 || s.OrgDailyUSD != 0.50 || s.GlobalDailyUSD != 20 || s.TurnsInFlight != 1 {
		t.Fatalf("caps = %d / %v / %v / %d", s.QuestionsPerMonth, s.OrgDailyUSD, s.GlobalDailyUSD, s.TurnsInFlight)
	}
	if s.MaxPromptTokens != 100_000 || HardMaxPromptTokens != 100_000 {
		t.Fatalf("prompt bound = %d", s.MaxPromptTokens)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := enabled().Validate(); err != nil {
		t.Fatal(err)
	}
}

// TestSettingsRules: one case per settingsRules row.
func TestSettingsRules(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		mut  func(*Settings)
		want string
	}{
		{"provider id", func(s *Settings) { s.Provider = "Open Router" }, "provider"},
		{"no kind", func(s *Settings) { s.Kind = "" }, "provider"},
		{"plain http endpoint", func(s *Settings) { s.BaseURL = "http://127.0.0.1:11434/v1" }, "provider"},
		{"model", func(s *Settings) { s.Model = "Claude Haiku" }, "model"},
		{"model without its price entry", func(s *Settings) { s.Model = "claude-opus-5-5" }, "price entry"},
		{"no long-context rule", func(s *Settings) { s.Price.LongContextTokens = 0 }, "long-context"},
		{"prompt above the long-context threshold", func(s *Settings) { s.Price.LongContextTokens = 50_000 }, "prompt"},
		{"turn timeout", func(s *Settings) { s.TurnTimeout = 10 * time.Minute }, "turn timeout"},
		{"worst case over the org daily cap", func(s *Settings) { s.MaxRounds, s.MaxOutputTokens = 64, 128_000 }, "worst case"},
		{"effort", func(s *Settings) { s.Effort = "extreme" }, "effort"},
		{"agent", func(s *Settings) { s.DefaultAgent = "claude code" }, "harness"},
		{"questions", func(s *Settings) { s.QuestionsPerMonth = -1 }, "questions"},
		{"org daily", func(s *Settings) { s.OrgDailyUSD = math.Inf(1) }, "org daily"},
		{"global daily", func(s *Settings) { s.GlobalDailyUSD = -1 }, "global daily"},
		{"org above global", func(s *Settings) { s.OrgDailyUSD = 30 }, "exceeds"},
		{"in flight", func(s *Settings) { s.TurnsInFlight = 0 }, "in flight"},
		{"prompt above 100K", func(s *Settings) { s.MaxPromptTokens = 100_001 }, "prompt"},
		{"output", func(s *Settings) { s.MaxOutputTokens = 0 }, "output"},
		{"rounds", func(s *Settings) { s.MaxRounds = 65 }, "rounds"},
		{"price", func(s *Settings) { s.Price.CacheReadPerMTok = -1 }, "prices"},
		{"zero price on", func(s *Settings) { s.Price.OutPerMTok = 0 }, "worst case"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := enabled()
			tc.mut(&s)
			err := s.Validate()
			if !errors.Is(err, ErrSettings) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestApplyNarrowsEnabled: a staff row overrides field by field, can
// switch the assistant off, and never switches on one the config left off.
func TestApplyNarrowsEnabled(t *testing.T) {
	t.Parallel()
	on, off := true, false
	effort := "medium"
	q := int64(5)
	s := enabled().Apply(&Override{Effort: &effort, QuestionsPerMonth: &q})
	if !s.Enabled || s.Model != DefaultModel || s.Effort != effort || s.QuestionsPerMonth != 5 || s.OrgDailyUSD != DefaultOrgDailyUSD {
		t.Fatalf("applied = %+v", s)
	}
	if enabled().Apply(&Override{Enabled: &off}).Enabled {
		t.Fatal("a staff row must switch the assistant off")
	}
	if Defaults().Apply(&Override{Enabled: &on}).Enabled {
		t.Fatal("a staff row must not switch on an assistant the config left off")
	}
	if got := enabled().Apply(nil); got != enabled() {
		t.Fatal("a nil override changes nothing")
	}
}

// TestEstimateUSD: rounds+1 calls at the prompt bound (the dearer of input
// and a cache write) plus the output cap.
func TestEstimateUSD(t *testing.T) {
	t.Parallel()
	got := EstimateUSD(enabled(), 8)
	want := 9 * (100_000*0.125 + 4096*0.50) / 1_000_000
	if math.Abs(got-want) > 1e-12 {
		t.Fatalf("EstimateUSD = %v, want %v", got, want)
	}
	if got >= DefaultOrgDailyUSD {
		t.Fatalf("one default turn's worst case %v must fit the org's daily cap", got)
	}
}

// TestRequestCapOrder: one case per cap, each refused by exactly its row,
// plus the admitted case.
func TestRequestCapOrder(t *testing.T) {
	t.Parallel()
	free := Allowance{Entitled: true, QuestionsPerMonth: 20}
	small := WorstCase{PromptBytes: 30_000, Rounds: 4}
	cases := []struct {
		name string
		s    func() Settings
		a    Allowance
		sp   Spend
		w    WorstCase
		want string
	}{
		{name: "admitted", s: enabled, a: free, w: small},
		{name: "prompt bound", s: enabled, a: free, w: WorstCase{PromptBytes: 300_003}, want: CapPromptBound},
		{name: "one at a time", s: enabled, a: free, sp: Spend{OrgOpen: 1}, w: small, want: CapOrgInFlight},
		{name: "20 questions", s: enabled, a: free, sp: Spend{OrgMonthQuestions: 20}, w: small, want: CapOrgQuestions},
		{name: "plan lower than staff", s: enabled, a: Allowance{Entitled: true, QuestionsPerMonth: 3}, sp: Spend{OrgMonthQuestions: 3}, w: small, want: CapOrgQuestions},
		{name: "staff zero", s: func() Settings { s := enabled(); s.QuestionsPerMonth = 0; return s }, a: Allowance{Entitled: true, Unlimited: true}, w: small, want: CapOrgQuestions},
		{name: "org daily", s: enabled, a: free, sp: Spend{OrgDay: 0.45}, w: small, want: CapOrgDailyUSD},
		{name: "global daily", s: enabled, a: free, sp: Spend{GlobalDay: 19.95}, w: small, want: CapGlobalDailyUSD},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := reserve.Admit(Request(tc.s(), tc.a, tc.sp, tc.w))
			ce := Explain(d)
			switch {
			case tc.want == "" && ce != nil:
				t.Fatalf("refused %s, want admitted", ce.Cap)
			case tc.want != "" && (ce == nil || ce.Cap != tc.want):
				t.Fatalf("decision %+v, want refusal %s", d, tc.want)
			}
			if ce != nil && (!strings.Contains(ce.Message, "own model key keeps working") || !errors.Is(ce, ErrCapReached)) {
				t.Fatalf("refusal %q must say the org's own key keeps working", ce.Message)
			}
		})
	}
}

// TestCloseRules: one case per closeRules row.
func TestCloseRules(t *testing.T) {
	t.Parallel()
	p := enabled().Price
	cases := []struct {
		name    string
		u       *Usage
		rule    string
		outcome reserve.Outcome
		actual  float64
	}{
		{name: "lost", u: nil, rule: CloseLost, outcome: reserve.OutcomeReconcile},
		{name: "no model call", u: &Usage{}, rule: CloseNoModel, outcome: reserve.OutcomeRelease},
		// A forwarded call whose usage never came keeps the whole worst case,
		// even when the rest of the report would settle cheaper (review item 1).
		{name: "an unmetered call", u: &Usage{Input: 10, Output: 1, Calls: 1, UnmeteredCalls: 1}, rule: CloseUnmetered, outcome: reserve.OutcomeReconcile},
		{
			name: "long context", u: &Usage{Input: 120_000, Output: 1_000, Calls: 1, MaxPrompt: 120_000}, rule: CloseSettle, outcome: reserve.OutcomeSettle,
			actual: 5 * (120_000*0.10 + 1_000*0.50) / 1_000_000,
		},
		{
			name: "settles", u: &Usage{Input: 10_000, Output: 2_000, CacheRead: 40_000, CacheWrite: 8_000, Calls: 3}, rule: CloseSettle, outcome: reserve.OutcomeSettle,
			actual: (10_000*0.10 + 2_000*0.50 + 40_000*0.01 + 8_000*0.125) / 1_000_000,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, rule := CloseFor(tc.u, p)
			if rule != tc.rule || c.Outcome != tc.outcome || math.Abs(c.Actual-tc.actual) > 1e-15 {
				t.Fatalf("CloseFor = %+v %s, want %s %s %v", c, rule, tc.outcome, tc.rule, tc.actual)
			}
		})
	}
}

// memLedger is an in-memory Ledger with the same decision path as pastore:
// it reads the Spend from its holds and decides through Request.
type memLedger struct {
	mu    sync.Mutex
	holds map[string]*memHold
	n     int
}

type memHold struct {
	org      string
	estimate float64
	booked   float64
	open     bool
	released bool
	day      string
	month    string
	created  time.Time
}

func (l *memLedger) Reserve(_ context.Context, in LedgerReserve) (string, reserve.Decision, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.holds == nil {
		l.holds = map[string]*memHold{}
	}
	day, month := in.Now.Format("2006-01-02"), in.Now.Format("2006-01")
	var sp Spend
	for _, h := range l.holds {
		amt := h.booked
		if h.open {
			amt = h.estimate
		}
		if h.day == day {
			sp.GlobalDay += amt
			if h.org == in.Org {
				sp.OrgDay += amt
			}
		}
		if h.org == in.Org && h.month == month && !h.released {
			sp.OrgMonthQuestions++
		}
		if h.org == in.Org && h.open && in.Now.Sub(h.created) < in.StaleAfter {
			sp.OrgOpen++
		}
	}
	d := reserve.Admit(Request(in.Settings, in.Allowance, sp, in.Worst))
	if !d.Admitted {
		return "", d, nil
	}
	l.n++
	id := fmt.Sprintf("pa_%d", l.n)
	l.holds[id] = &memHold{org: in.Org, estimate: in.EstimateUSD, open: true, day: day, month: month, created: in.Now}
	return id, d, nil
}

func (l *memLedger) Close(_ context.Context, id string, c reserve.Close, _ *Usage, _ time.Time) (reserve.Settlement, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	h, ok := l.holds[id]
	if !ok {
		return reserve.Settlement{}, errors.New("unknown hold")
	}
	st := reserve.HoldFinal
	if h.open {
		st = reserve.HoldOpen
	}
	s, err := reserve.Settle(reserve.Hold{State: st, Estimate: h.estimate}, c)
	if err != nil || s.Noop {
		return s, err
	}
	h.open, h.booked, h.released = false, s.Booked, c.Outcome == reserve.OutcomeRelease
	return s, nil
}

func (l *memLedger) ReconcileStale(ctx context.Context, olderThan, now time.Time) (int, error) {
	n := 0
	for id, h := range l.holds {
		if h.open && h.created.Before(olderThan) {
			if _, err := l.Close(ctx, id, reserve.Close{Outcome: reserve.OutcomeReconcile}, nil, now); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

func testMeter(s Settings, a Allowance, now *time.Time) (*Meter, *memLedger, *bool) {
	l := &memLedger{}
	closed := false
	return &Meter{
		Settings:     func(context.Context) (Settings, error) { return s, nil },
		Allowance:    func(context.Context, string) (Allowance, error) { return a, nil },
		KillSwitch:   func(context.Context, string) (bool, error) { return closed, nil },
		GatewayReady: func(context.Context, Settings) (bool, pc.AssistantReason, error) { return true, "", nil },
		Ledger:       l,
		Now:          func() time.Time { return *now },
	}, l, &closed
}

func capOf(err error) string {
	var ce *CapError
	if errors.As(err, &ce) {
		return ce.Cap
	}
	return ""
}

// TestMeterRulingRFB4 runs the caps end to end: one turn at a time, 20
// questions a month, and the month resetting; a turn that never reached the
// model costs no question.
func TestMeterRulingRFB4(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m, _, _ := testMeter(enabled(), Allowance{Entitled: true, QuestionsPerMonth: 20}, &now)
	w := WorstCase{PromptBytes: 60_000, Rounds: 50}
	h, err := m.Reserve(ctx, "org-a", w)
	if err != nil {
		t.Fatal(err)
	}
	if h.Terms.MaxRounds != DefaultMaxRounds || h.Terms.Effort != "high" || h.Terms.Model != "claude-haiku-5-5" || h.Terms.MaxPromptTokens != 100_000 {
		t.Fatalf("terms = %+v", h.Terms)
	}
	if _, err := m.Reserve(ctx, "org-a", w); capOf(err) != CapOrgInFlight {
		t.Fatalf("second turn in flight: %v, want %s", err, CapOrgInFlight)
	}
	if _, err := m.Reserve(ctx, "org-b", w); err != nil {
		t.Fatalf("another org is not held by org-a's turn: %v", err)
	}
	// A turn that never reached the model is released: no question used.
	if err := m.Settle(ctx, h, &Usage{}); err != nil {
		t.Fatal(err)
	}
	real := &Usage{Input: 2_000, Output: 400, CacheRead: 30_000, CacheWrite: 1_000, Calls: 2}
	for i := 0; i < 20; i++ {
		h, err := m.Reserve(ctx, "org-a", w)
		if err != nil {
			t.Fatalf("question %d: %v", i+1, err)
		}
		if err := m.Settle(ctx, h, real); err != nil {
			t.Fatal(err)
		}
		if err := m.Settle(ctx, h, real); err != nil {
			t.Fatalf("a second settle must be a no-op: %v", err)
		}
	}
	if _, err := m.Reserve(ctx, "org-a", w); capOf(err) != CapOrgQuestions {
		t.Fatalf("21st question: %v, want %s", err, CapOrgQuestions)
	}
	now = time.Date(2027, 1, 1, 0, 0, 1, 0, time.UTC)
	if _, err := m.Reserve(ctx, "org-a", w); err != nil {
		t.Fatalf("a new month resets the questions: %v", err)
	}
}

// TestMeterOrgDaily: the org's daily dollars hold when usage is lost (the
// worst case stays booked).
func TestMeterOrgDaily(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m, _, _ := testMeter(enabled(), Allowance{Entitled: true, Unlimited: true}, &now)
	w := WorstCase{PromptBytes: 60_000}
	booked := 0.0
	for {
		h, err := m.Reserve(ctx, "org-a", w)
		if err != nil {
			if capOf(err) != CapOrgDailyUSD {
				t.Fatalf("refusal %v, want %s", err, CapOrgDailyUSD)
			}
			break
		}
		booked += h.EstimateUSD
		if err := m.Settle(ctx, h, nil); err != nil {
			t.Fatal(err)
		}
	}
	if booked > DefaultOrgDailyUSD {
		t.Fatalf("booked %v above the org's daily cap", booked)
	}
}

// TestMeterGlobalDaily: the platform's daily dollars hold across orgs.
func TestMeterGlobalDaily(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	s := enabled()
	s.GlobalDailyUSD = 1
	m, _, _ := testMeter(s, Allowance{Entitled: true, Unlimited: true}, &now)
	refused := ""
	for i := 0; i < 50 && refused == ""; i++ {
		h, err := m.Reserve(ctx, fmt.Sprintf("org-%d", i), WorstCase{PromptBytes: 1000})
		if err != nil {
			refused = capOf(err)
			break
		}
		_ = m.Settle(ctx, h, nil)
	}
	if refused != CapGlobalDailyUSD {
		t.Fatalf("refusal %q, want %s", refused, CapGlobalDailyUSD)
	}
}

// TestMeterGates: off, the kill switch, no entitlement and an unreadable
// input each refuse with their own plain sentence.
func TestMeterGates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m, _, _ := testMeter(Defaults(), Allowance{Entitled: true, QuestionsPerMonth: 20}, &now)
	if _, err := m.Reserve(ctx, "org-a", WorstCase{}); capOf(err) != CapOff {
		t.Fatalf("disabled: %v", err)
	}
	m, _, closed := testMeter(enabled(), Allowance{Entitled: true, QuestionsPerMonth: 20}, &now)
	*closed = true
	if _, err := m.Reserve(ctx, "org-a", WorstCase{}); capOf(err) != CapOff {
		t.Fatalf("kill switch: %v", err)
	}
	m, _, _ = testMeter(enabled(), Allowance{}, &now)
	if _, err := m.Reserve(ctx, "org-a", WorstCase{}); capOf(err) != CapNotEntitled {
		t.Fatalf("not entitled: %v", err)
	}
	m, _, _ = testMeter(enabled(), Allowance{Entitled: true, QuestionsPerMonth: 20}, &now)
	m.Allowance = func(context.Context, string) (Allowance, error) {
		return Allowance{}, errors.New("db down: secret detail")
	}
	_, err := m.Reserve(ctx, "org-a", WorstCase{})
	var ce *CapError
	if !errors.As(err, &ce) || ce.Cap != CapUnavailable || ce.Cause() == nil || strings.Contains(ce.Error(), "secret detail") {
		t.Fatalf("unreadable input: %v", err)
	}
	if _, err := (&Meter{}).Reserve(ctx, "org-a", WorstCase{}); capOf(err) != CapUnavailable {
		t.Fatalf("unwired meter: %v", err)
	}
}

// TestMeterSweepFreesTheSlot: a turn that died without settling holds the
// org's one slot until the stale horizon, then the sweep books its worst case.
func TestMeterSweepFreesTheSlot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m, _, _ := testMeter(enabled(), Allowance{Entitled: true, QuestionsPerMonth: 20}, &now)
	if _, err := m.Reserve(ctx, "org-a", WorstCase{}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(DefaultStaleAfter + time.Second)
	if _, err := m.Reserve(ctx, "org-a", WorstCase{}); err != nil {
		t.Fatalf("a stale hold no longer counts as in flight: %v", err)
	}
	now = now.Add(DefaultStaleAfter + time.Second)
	if n, err := m.Sweep(ctx); err != nil || n != 2 {
		t.Fatalf("Sweep = %d, %v", n, err)
	}
}

// TestOverrideFromAndCheckRow: the envelope row converts field by field,
// and a row that could never run on the defaults is refused.
func TestOverrideFromAndCheckRow(t *testing.T) {
	t.Parallel()
	if _, err := CheckRow(nil, testCatalog()); OverrideFrom(nil) != nil || err != nil {
		t.Fatal("no row is no override")
	}
	off, q, effort := false, int64(7), "medium"
	row := &pc.AssistantAvailability{Enabled: &off, QuestionsPerMonth: &q, Effort: &effort, Reason: "r", Author: "staff:x"}
	s := enabled().Apply(OverrideFrom(row))
	if s.Enabled || s.QuestionsPerMonth != 7 || s.Effort != "medium" {
		t.Fatalf("applied = %+v", s)
	}
	if _, err := CheckRow(row, testCatalog()); err != nil {
		t.Fatal(err)
	}
	// The harness is checked for shape here; whether a host may run it is
	// its gateway's report (ChoiceStatus).
	agent, harnessName := "codex", "pi"
	if got := OverrideFrom(&pc.AssistantAvailability{DefaultAgent: &agent}); *got.DefaultAgent != "codex" {
		t.Fatalf("default_agent = %v", got.DefaultAgent)
	}
	if got := OverrideFrom(&pc.AssistantAvailability{DefaultAgent: &agent, Harness: &harnessName}); *got.DefaultAgent != "pi" {
		t.Fatalf("harness wins: %v", got.DefaultAgent)
	}
	// The two effort vocabularies are one.
	if !slices.Equal(KnownEfforts(), pc.AssistantEfforts()) {
		t.Fatalf("efforts %v vs %v", KnownEfforts(), pc.AssistantEfforts())
	}
}

// TestUnpricedHoldKeepsTheWorstCase: a hold that did not come from Reserve
// (no price) never settles at $0.
func TestUnpricedHoldKeepsTheWorstCase(t *testing.T) {
	t.Parallel()
	c, rule := CloseFor(&Usage{Input: 1000, Output: 100, Calls: 1}, Price{})
	if rule != CloseUnpriced || c.Outcome != reserve.OutcomeReconcile {
		t.Fatalf("CloseFor = %+v %s", c, rule)
	}
}

// TestMeterGatewayNotReady: a gateway without a usable platform key, or
// without the platform credential for the agent, is unavailable: no
// question is spent.
func TestMeterGatewayNotReady(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m, l, _ := testMeter(enabled(), Allowance{Entitled: true, QuestionsPerMonth: 20}, &now)
	var asked struct{ kind, agent, model string }
	m.GatewayReady = func(_ context.Context, s Settings) (bool, pc.AssistantReason, error) {
		asked.kind, asked.agent, asked.model = s.Kind, s.DefaultAgent, s.Model
		return false, pc.ReasonNoKey, nil
	}
	if _, err := m.Reserve(context.Background(), "org-a", WorstCase{}); capOf(err) != CapUnavailable {
		t.Fatalf("not ready: %v", err)
	}
	if asked.kind != "anthropic" || asked.agent != "pi" || asked.model != DefaultModel || len(l.holds) != 0 {
		t.Fatalf("asked %+v, holds %d", asked, len(l.holds))
	}
}

// TestStaleHorizonCoversTheDeadline: the in-flight horizon is never below
// twice the turn deadline, whatever StaleAfter says.
func TestStaleHorizonCoversTheDeadline(t *testing.T) {
	t.Parallel()
	m := &Meter{StaleAfter: time.Minute}
	if got := m.staleAfter(MaxTurnTimeout); got != 2*MaxTurnTimeout {
		t.Fatalf("staleAfter = %v", got)
	}
	if DefaultStaleAfter < 2*MaxTurnTimeout {
		t.Fatal("the default horizon is shorter than two maximal turns")
	}
	h, err := func() (Hold, error) {
		now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
		mm, _, _ := testMeter(enabled(), Allowance{Entitled: true, QuestionsPerMonth: 20}, &now)
		return mm.Reserve(context.Background(), "org-a", WorstCase{})
	}()
	if err != nil || h.Terms.Timeout != DefaultTurnTimeout {
		t.Fatalf("terms timeout = %v, %v", h.Terms.Timeout, err)
	}
}
