package credits

import (
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDecideTable(t *testing.T) {
	base := Position{CapCents: DefaultCapCents}
	cases := []struct {
		name string
		p    Position
		may  bool
		code string
	}{
		{"fresh starter", Position{BalanceCents: 1000, CapCents: DefaultCapCents}, true, ""},
		{"hold wins over credit", Position{BalanceCents: 1000, Held: true, HeldReason: "live check"}, false, CodeHeld},
		{"closed", Position{BalanceCents: 1000, Closed: true}, false, CodeAccountClosed},
		{"payment failed even with credit", Position{BalanceCents: 1000, PaymentFailed: true, Paying: true}, false, CodePaymentFailed},
		{"credit used up, no card", Position{BalanceCents: 1000, OpenUsageCents: 1000, MonthUsageCents: 1000, CapCents: DefaultCapCents}, false, CodeCreditsExhausted},
		{"credit used up, card", Position{BalanceCents: 1000, OpenUsageCents: 1500, MonthUsageCents: 1500, Paying: true, CapCents: DefaultCapCents}, true, ""},
		{"at the cap", Position{BalanceCents: 8000, OpenUsageCents: 18000, MonthUsageCents: 18000, Paying: true, CapCents: DefaultCapCents}, false, CodeSpendCapReached},
		{"just under the cap", Position{BalanceCents: 8000, OpenUsageCents: 17999, MonthUsageCents: 17999, Paying: true, CapCents: DefaultCapCents}, true, ""},
		{"cap 0 means credits only", Position{BalanceCents: 1000, OpenUsageCents: 1000, MonthUsageCents: 1000, Paying: true}, false, CodeSpendCapReached},
		{"last month's debt does not count against this month's cap", Position{BalanceCents: -50000, OpenUsageCents: 10, MonthUsageCents: 10, Paying: true, CapCents: DefaultCapCents}, true, ""},
		{"zero state with no card", base, false, CodeCreditsExhausted},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := Decide(c.p)
			if v.MayCreate != c.may || v.Code != c.code {
				t.Fatalf("Decide = %+v, want may=%v code=%q", v, c.may, c.code)
			}
			if !v.MayCreate && v.Reason == "" {
				t.Error("a refusal carries a reason")
			}
		})
	}
	if v := Decide(Position{BalanceCents: 1000, Held: true, HeldReason: "live check"}); v.Reason != "held by billing: live check" {
		t.Errorf("hold reason %q", v.Reason)
	}
	if v := Decide(Position{BalanceCents: 0, OpenUsageCents: 10000, MonthUsageCents: 10000, Paying: true, CapCents: 10000}); v.Reason != "the monthly spend cap of $100 is reached: raise it on the Billing page, or wait for next month" {
		t.Errorf("cap reason %q", v.Reason)
	}
}

func TestGrants(t *testing.T) {
	g := DefaultGrants
	cases := []struct {
		name              string
		kind              string
		reported, granted int64
		claim             bool
		want              int64
		code              string
	}{
		{"starter as reported", GrantStarter, 1000, 0, false, 1000, ""},
		{"starter capped at the rule", GrantStarter, 5000, 0, false, 1000, ""},
		{"verified step after starter", GrantVerified, 7000, 1000, true, 7000, ""},
		{"verified with no starter raises to 80", GrantVerified, 8000, 0, true, 8000, ""},
		{"verified capped by what is held", GrantVerified, 9000, 1000, true, 7000, ""},
		{"verified without claim", GrantVerified, 7000, 1000, false, 0, "no_verified_claim"},
		{"unknown kind", "gift", 100, 0, true, 0, "bad_grant"},
		{"zero cents", GrantStarter, 0, 0, false, 0, "bad_grant"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, r := ReportedGrant(g, c.kind, c.reported, c.granted, c.claim)
			if c.code != "" {
				if r == nil || r.Code != c.code {
					t.Fatalf("refusal %v, want %s", r, c.code)
				}
				return
			}
			if r != nil || got != c.want {
				t.Fatalf("got %d %v, want %d", got, r, c.want)
			}
		})
	}
	if _, ok := g.WindowEnd(GrantStarter, time.Now()); ok {
		t.Error("default grants never expire")
	}
	g.VerifiedDays = 30
	at := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	if end, ok := g.WindowEnd(GrantVerified, at); !ok || !end.Equal(at.AddDate(0, 0, 30)) {
		t.Errorf("window end %v %v", end, ok)
	}
	for _, c := range []struct{ bal, grant, want int64 }{{8000, 7000, 7000}, {3000, 7000, 3000}, {-200, 7000, 0}} {
		if got := GrantEndWriteOff(c.bal, c.grant); got != c.want {
			t.Errorf("GrantEndWriteOff(%d,%d) = %d, want %d", c.bal, c.grant, got, c.want)
		}
	}
}

func TestClose(t *testing.T) {
	cases := []struct {
		name string
		in   CloseInput
		want ClosePlan
	}{
		{"credit left", CloseInput{BalanceCents: 500, Chargeable: true, CapCents: 10000}, ClosePlan{}},
		{"owed, card", CloseInput{BalanceCents: -2500, Chargeable: true, CapCents: 10000}, ClosePlan{OwedCents: 2500, ChargeCents: 2500}},
		{"owed past the cap", CloseInput{BalanceCents: -12500, Chargeable: true, CapCents: 10000}, ClosePlan{OwedCents: 12500, ChargeCents: 10000, OverCapCents: 2500}},
		{"no card forgives", CloseInput{BalanceCents: -300, CapCents: 10000}, ClosePlan{OwedCents: 300, NoCardCents: 300}},
		{"pending is not charged twice", CloseInput{BalanceCents: -2500, OwedChargeCents: 2000, Chargeable: true, CapCents: 10000}, ClosePlan{OwedCents: 500, ChargeCents: 500}},
		{"cap 0 writes it all off", CloseInput{BalanceCents: -2500, Chargeable: true}, ClosePlan{OwedCents: 2500, OverCapCents: 2500}},
		{"card removed since: owed, waits", CloseInput{BalanceCents: -2500, HadCard: true, CapCents: 10000}, ClosePlan{OwedCents: 2500, ChargeCents: 2500, Wait: true}},
		{"owed charges are not charged again", CloseInput{BalanceCents: -3000, OwedChargeCents: 2500, Chargeable: true, HadCard: true, CapCents: 10000}, ClosePlan{OwedCents: 500, ChargeCents: 500}},
		{"no owed charge: all collected", CloseInput{BalanceCents: -3000, Chargeable: true, HadCard: true, CapCents: 10000}, ClosePlan{OwedCents: 3000, ChargeCents: 3000}},
		{"owed charges cover the debt", CloseInput{BalanceCents: -1000, OwedChargeCents: 2500, Chargeable: true, HadCard: true, CapCents: 10000}, ClosePlan{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Close(c.in); got != c.want {
				t.Fatalf("Close = %+v, want %+v", got, c.want)
			}
		})
	}
	for _, c := range []struct {
		cost, credit int64
		card         bool
		want         Split
	}{
		{150, 1000, false, Split{150, 150, 0, 0}},
		{1500, 1000, true, Split{1500, 1000, 500, 0}},
		{1500, 1000, false, Split{1500, 1000, 0, 500}},
		{0, -200, true, Split{}},
	} {
		if got := SplitCost(c.cost, c.credit, c.card); got != c.want {
			t.Errorf("SplitCost(%d,%d,%v) = %+v, want %+v", c.cost, c.credit, c.card, got, c.want)
		}
	}
	for _, c := range []struct {
		bal, grant, paid int64
		want             Merge
	}{
		{8000, 8000, 0, Merge{8000, 0}},
		{12000, 8000, 4000, Merge{8000, 4000}},
		{-500, 1000, 0, Merge{0, -500}},
		// Usage spends the grant first: what is left of the paid credit
		// moves, only the grant still unused is written off.
		{500, 1000, 2500, Merge{0, 500}},
		{7500, 8000, 2500, Merge{5000, 2500}},
		{3000, 1000, 2500, Merge{500, 2500}},
	} {
		if got := MergePlan(c.bal, c.grant, c.paid); got != c.want {
			t.Errorf("MergePlan(%d,%d,%d) = %+v, want %+v", c.bal, c.grant, c.paid, got, c.want)
		}
	}
}

func TestSeqDecide(t *testing.T) {
	cases := []struct {
		name       string
		seq, last  int64
		kept, body string
		want       SeqOutcome
		code       string
		expect     int64
	}{
		{"first", 1, 0, "", "a", SeqAccept, "", 0},
		{"next", 2, 1, "", "b", SeqAccept, "", 0},
		{"duplicate", 1, 1, "a", "a", SeqDuplicate, "", 0},
		{"duplicate of a pruned batch", 1, 5, "", "z", SeqDuplicate, "", 0},
		{"conflict", 1, 1, "a", "b", SeqConflict, "seq_conflict", 2},
		{"gap", 3, 1, "", "c", SeqGap, "seq_gap", 2},
		{"zero", 0, 1, "", "c", SeqBad, "bad_request", 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, r := SeqDecide(c.seq, c.last, c.kept, c.body)
			if got != c.want {
				t.Fatalf("outcome %v, want %v", got, c.want)
			}
			if c.code == "" {
				if r != nil {
					t.Fatalf("refusal %v", r)
				}
				return
			}
			if r == nil || r.Code != c.code || r.Expect != c.expect {
				t.Fatalf("refusal %+v, want %s expect %d", r, c.code, c.expect)
			}
		})
	}
	_, r := SeqDecide(3, 1, "", "")
	if r.Msg != "batch 3 is past the next expected batch 2: resend from there" {
		t.Errorf("gap message %q", r.Msg)
	}
}

func TestValidators(t *testing.T) {
	for _, c := range []struct {
		s  string
		ok bool
	}{
		{"203.0.113.0/24", true},
		{"2001:db8:1::/48", true},
		{"203.0.113.7/32", false},
		{"203.0.113.7/24", false},
		{"203.0.0.0/16", false},
		{"2001:db8:1::1/48", false},
		{"2001:db8::/32", false},
		{"nonsense", false},
		{"::ffff:203.0.113.0/120", false},
	} {
		if r := CheckNetPrefix(c.s); (r == nil) != c.ok {
			t.Errorf("CheckNetPrefix(%q) = %v, want ok=%v", c.s, r, c.ok)
		}
	}
	if r := CheckNetPrefix("203.0.113.7/32"); r.Msg != "netPrefix is an IPv4 /24 or an IPv6 /48 (a network, never an address): got 203.0.113.7/32" {
		t.Errorf("message %q", r.Msg)
	}
	for _, c := range []struct {
		cents int64
		ok    bool
	}{{1000, true}, {100000, true}, {500, false}, {1050, false}, {100100, false}} {
		if r := CheckTopUp(c.cents); (r == nil) != c.ok {
			t.Errorf("CheckTopUp(%d) = %v", c.cents, r)
		}
	}
	for _, c := range []struct {
		fee float64
		ok  bool
	}{{0, true}, {0.03, true}, {1, true}, {5, false}, {-0.01, false}} {
		if r := CheckCommandFee(c.fee); (r == nil) != c.ok {
			t.Errorf("CheckCommandFee(%v) = %v", c.fee, r)
		}
	}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	if r := CheckClosablePeriod("2026-12", now); r == nil || r.Code != "month_not_ended" || r.Msg != "2026-12 has not ended" {
		t.Errorf("not ended: %v", r)
	}
	if r := CheckClosablePeriod("2026-11", now); r != nil {
		t.Errorf("ended: %v", r)
	}
	if r := CheckClosablePeriod("2026-13", now); r == nil || r.Code != "bad_period" {
		t.Errorf("bad: %v", r)
	}
	if r := CheckNotice("ntc_3", "newsletter", "a@example.com", "s", "t"); r == nil || r.Msg != `kind "newsletter" is not a transactional notice a node may send` {
		t.Errorf("notice: %v", r)
	}
	if r := CheckNotice("ntc_1", "org_invite", "person@example.com", "s", "t"); r != nil {
		t.Errorf("notice ok: %v", r)
	}
	if r := CheckNotice("ntc_1", "org_invite", "not an address", "s", "t"); r == nil {
		t.Error("bad address accepted")
	}
	for _, c := range []struct {
		cents int64
		ok    bool
	}{{0, true}, {10000, true}, {MaxCapCents, true}, {MaxCapCents + 100, false}, {150, false}, {-100, false}} {
		if err := CheckCap(c.cents); (err == nil) != c.ok {
			t.Errorf("CheckCap(%d) = %v", c.cents, err)
		}
	}
	if r := CheckOrg(""); r == nil || r.Msg != "org is required" {
		t.Errorf("org: %v", r)
	}
	if CheckUAFamily("chrome/desktop") != nil || CheckUAFamily("Mozilla/5.0 (X11)") == nil {
		t.Error("ua family")
	}
}

func TestCards(t *testing.T) {
	if got := TestCardFingerprint("4000002760003184"); got != "fp_test_1e42f20d8ab910440a2c5d30" {
		t.Errorf("test fingerprint %s (the contract's api-events card)", got)
	}
	if n, ok := NormalizeCardNumber("4000 0027 6000 3184"); !ok || n != "4000002760003184" || TestCardBrand(n) != "visa" {
		t.Errorf("normalize %q %v", n, ok)
	}
	if _, ok := NormalizeCardNumber("4000x"); ok {
		t.Error("letters accepted")
	}
	a, b := PaddleCardFingerprint("Visa", "4242", 12, 2029), PaddleCardFingerprint("visa", "4242", 12, 2029)
	if a != b || a == PaddleCardFingerprint("visa", "4242", 11, 2029) {
		t.Error("paddle fingerprint")
	}
	if USD(10000) != "$100" || USD(1250) != "$12.50" || USD(-5) != "-$0.05" {
		t.Error("USD")
	}
}

// TestAdjust is the adjustment table, one case per action and status.
func TestAdjust(t *testing.T) {
	cases := []struct {
		name, action, status string
		charge               ChargeKind
		want                 AdjustEffect
	}{
		{"refund pending", "refund", "pending_approval", ChargeTopUp, AdjustEffect{}},
		{"refund rejected", "refund", "rejected", ChargeTopUp, AdjustEffect{}},
		{"refund reversed", "refund", "reversed", ChargeTopUp, AdjustEffect{}},
		{"top-up refund", "refund", "approved", ChargeTopUp, AdjustEffect{ReverseCents: -700}},
		{"top-up credit", "credit", "approved", ChargeTopUp, AdjustEffect{ReverseCents: -700}},
		{"month refund forgiven", "refund", "approved", ChargeMonthly, AdjustEffect{ReverseCents: -700, WriteOffCents: 700}},
		{"month credit forgiven", "credit", "approved", ChargeMonthly, AdjustEffect{ReverseCents: -700, WriteOffCents: 700}},
		{"chargeback of a top-up", "chargeback", "approved", ChargeTopUp, AdjustEffect{ReverseCents: -700, Hold: true, HoldReason: "a payment was charged back"}},
		{"chargeback of a month", "chargeback", "approved", ChargeMonthly, AdjustEffect{ReverseCents: -700, Hold: true, HoldReason: "a payment was charged back"}},
		{"chargeback pending", "chargeback", "pending_approval", ChargeTopUp, AdjustEffect{}},
		{"chargeback warning", "chargeback_warning", "approved", ChargeTopUp, AdjustEffect{Hold: true, HoldReason: "a chargeback was opened on a payment"}},
		{"chargeback reversed", "chargeback_reverse", "approved", ChargeTopUp, AdjustEffect{ReverseCents: 700, Lift: true}},
		{"unknown action", "mystery", "approved", ChargeTopUp, AdjustEffect{}},
	}
	for _, c := range cases {
		if got := Adjust(c.action, c.status, c.charge, 700); got != c.want {
			t.Errorf("%s: Adjust = %+v, want %+v", c.name, got, c.want)
		}
	}
	if AdjustRef("adj_1") != "refund:adj_1" {
		t.Fatal("AdjustRef")
	}
}

// TestCheckUsageRecord walks the usage record table, one case per row.
func TestCheckUsageRecord(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	ok := UsageFacts{Org: "org_a", Tier: "sealed", Minutes: 5, Window: now.Add(-10 * time.Minute).Unix(), Seconds: [4]float64{300, 600, 0, 0}}
	with := func(f func(*UsageFacts)) UsageFacts { u := ok; f(&u); return u }
	cases := []struct {
		name string
		u    UsageFacts
		want string
	}{
		{"a good record", ok, ""},
		{"no org", with(func(u *UsageFacts) { u.Org = "" }), "bad_org"},
		{"an org over 128 characters", with(func(u *UsageFacts) { u.Org = strings.Repeat("o", 129) }), "bad_org"},
		{"zero minutes", with(func(u *UsageFacts) { u.Minutes = 0 }), "bad_minutes"},
		{"61 minutes", with(func(u *UsageFacts) { u.Minutes = 61 }), "bad_minutes"},
		{"a tier over 64", with(func(u *UsageFacts) { u.Tier = strings.Repeat("t", 65) }), "bad_tier"},
		{"no window", with(func(u *UsageFacts) { u.Window = 0 }), "bad_window"},
		{"a window before the service", with(func(u *UsageFacts) { u.Window = time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC).Unix() }), "bad_window"},
		{"a window within the skew", with(func(u *UsageFacts) { u.Window = now.Add(50 * time.Minute).Unix() }), ""},
		{"a far-future window", with(func(u *UsageFacts) { u.Window = now.AddDate(300, 0, 0).Unix() }), "future_window"},
		{"negative seconds", with(func(u *UsageFacts) { u.Seconds[2] = -1 }), "bad_seconds"},
		{"infinite seconds", with(func(u *UsageFacts) { u.Seconds[0] = math.Inf(1) }), "bad_seconds"},
		{"seconds at the bound", with(func(u *UsageFacts) { u.Seconds[1] = 5 * 60 * MaxUnitsPerRecord }), ""},
		{"seconds past the bound", with(func(u *UsageFacts) { u.Seconds[1] = 5*60*MaxUnitsPerRecord + 1 }), "seconds_out_of_bounds"},
	}
	for _, c := range cases {
		if got := CheckUsageRecord(c.u, now); got != c.want {
			t.Errorf("%s: CheckUsageRecord = %q, want %q", c.name, got, c.want)
		}
	}
}

// TestBillingPeriod: a record for a closed month is billed in the next
// month not closed, a closed current month included (round 3, item 1).
func TestBillingPeriod(t *testing.T) {
	closedSet := func(ps ...string) func(string) bool {
		return func(p string) bool { return slices.Contains(ps, p) }
	}
	oct := time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		window  time.Time
		current string
		closed  func(string) bool
		want    string
	}{
		{"an open month", oct, "2026-12", closedSet(), "2026-10"},
		{"October closed: November", oct, "2026-12", closedSet("2026-10"), "2026-11"},
		{"October and November closed: December", oct, "2026-12", closedSet("2026-10", "2026-11"), "2026-12"},
		{"a closed current month is skipped too", oct, "2026-11", closedSet("2026-10", "2026-11"), "2026-12"},
		{"a window ahead of the current month", time.Date(2027, 1, 1, 0, 10, 0, 0, time.UTC), "2026-12", closedSet(), "2026-12"},
		{"a window ahead of a closed current month", time.Date(2027, 1, 1, 0, 10, 0, 0, time.UTC), "2026-12", closedSet("2026-12"), "2027-01"},
		{"across a year", time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), "2027-02", closedSet("2026-12"), "2027-01"},
	}
	for _, c := range cases {
		if got := BillingPeriod(c.window, c.current, c.closed); got != c.want {
			t.Errorf("%s: BillingPeriod = %q, want %q", c.name, got, c.want)
		}
	}
}

// TestSpreadNotBilled: a wallet's write-off is shared among the month's
// invoices in proportion, never more than an invoice's billed amount, and
// the shares sum to what can be taken.
func TestSpreadNotBilled(t *testing.T) {
	cases := []struct {
		name   string
		billed []int64
		cents  int64
		want   []int64
	}{
		{"one invoice past the cap", []int64{15000}, 5000, []int64{5000}},
		{"nothing to spread", []int64{100, 200}, 0, []int64{0, 0}},
		{"in proportion", []int64{10000, 5000}, 3000, []int64{2000, 1000}},
		{"rounding goes to the largest remainder", []int64{1, 1, 1}, 2, []int64{1, 1, 0}},
		{"rounding: a tie goes to the earlier", []int64{3, 3, 4}, 5, []int64{2, 1, 2}},
		{"more than billed: all of it", []int64{700, 300}, 5000, []int64{700, 300}},
		{"an invoice with nothing billed takes nothing", []int64{0, 900}, 400, []int64{0, 400}},
		{"no invoices", nil, 400, []int64{}},
	}
	for _, c := range cases {
		got := SpreadNotBilled(c.billed, c.cents)
		var sum int64
		for i := range got {
			sum += got[i]
		}
		if len(got) != len(c.want) {
			t.Fatalf("%s: SpreadNotBilled = %v, want %v", c.name, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("%s: SpreadNotBilled = %v, want %v", c.name, got, c.want)
			}
		}
		var total int64
		for _, b := range c.billed {
			total += b
		}
		if sum != min(c.cents, total) {
			t.Fatalf("%s: shares sum to %d, want %d", c.name, sum, min(c.cents, total))
		}
	}
}

// TestLiftAfterReverse: a reversed chargeback lifts only a chargeback's own
// hold, and only when no other chargeback of the wallet is open.
func TestLiftAfterReverse(t *testing.T) {
	cases := []struct {
		name   string
		held   bool
		reason string
		open   int
		want   bool
	}{
		{"not held", false, HoldChargedBack, 0, false},
		{"charged back, last one reversed", true, HoldChargedBack, 0, true},
		{"warning, last one reversed", true, HoldChargebackOpened, 0, true},
		{"another chargeback still open", true, HoldChargedBack, 1, false},
		{"an operator hold stays", true, "operator: fraud review", 0, false},
		{"a hold with no reason stays", true, "", 0, false},
	}
	for _, c := range cases {
		if got := LiftAfterReverse(c.held, c.reason, c.open); got != c.want {
			t.Errorf("%s: LiftAfterReverse = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestImportRow: imported grants are capped at the grant rules and need a
// claim for verified; paid rows are bounded per wallet.
func TestImportRow(t *testing.T) {
	g := DefaultGrants
	cases := []struct {
		name            string
		kind            string
		cents, granted  int64
		claim           bool
		paidLeft        int64
		wantKind        ImportKind
		wantCents       int64
		wantRefusalCode string
	}{
		{"starter", "starter", 1000, 0, false, 0, ImportGrant, 1000, ""},
		{"starter over the rule", "starter", 5000, 0, false, 0, ImportGrant, 1000, ""},
		{"second starter", "starter", 1000, 1000, false, 0, ImportSkip, 0, ""},
		{"verified with claim", "verified", 7000, 1000, true, 0, ImportGrant, 7000, ""},
		{"verified over the rule", "verified", 9000, 1000, true, 0, ImportGrant, 7000, ""},
		{"verified without claim", "verified", 7000, 1000, false, 0, ImportSkip, 0, ""},
		{"verified already held", "verified", 7000, 8000, true, 0, ImportSkip, 0, ""},
		{"top-up within bound", "topup", 2500, 0, false, 100000, ImportPaid, 2500, ""},
		{"top-up past bound", "auto_topup", 2500, 0, false, 1000, ImportPaid, 1000, ""},
		{"bound used up", "operator", 2500, 0, false, 0, ImportSkip, 0, ""},
		{"zero", "starter", 0, 0, false, 0, ImportSkip, 0, ""},
		{"unknown kind", "gift", 100, 0, false, 100000, ImportSkip, 0, "bad_import"},
	}
	for _, c := range cases {
		k, n, r := ImportRow(g, c.kind, c.cents, c.granted, c.claim, c.paidLeft)
		code := ""
		if r != nil {
			code = r.Code
		}
		if k != c.wantKind || n != c.wantCents || code != c.wantRefusalCode {
			t.Errorf("%s: ImportRow = %v %d %q, want %v %d %q", c.name, k, n, code, c.wantKind, c.wantCents, c.wantRefusalCode)
		}
	}
}

// TestIdentity: only an Observer account id links wallets, never an email.
func TestIdentity(t *testing.T) {
	for key, want := range map[string]bool{
		IdentityOfAccount("0b9a6a1e-6f7c-4d3e-9a2b-1c2d3e4f5a6b"): true,
		"acct:ann@example.com":                      false,
		"email:ann@example.com":                     false,
		"acct:0B9A6A1E-6F7C-4D3E-9A2B-1C2D3E4F5A6B": false,
		"": false,
	} {
		if ValidIdentity(key) != want {
			t.Errorf("ValidIdentity(%q) = %v", key, !want)
		}
	}
}

func TestSendOutcome(t *testing.T) {
	cases := []struct {
		status int
		want   SendState
	}{
		{200, SendSent},
		{201, SendSent},
		{299, SendSent},
		{400, SendRetry},
		{401, SendRetry},
		{403, SendRetry},
		{404, SendRetry},
		{409, SendRetry},
		{422, SendRetry},
		{429, SendRetry},
		{408, SendUnknown},
		{0, SendUnknown},
		{500, SendUnknown},
		{502, SendUnknown},
		{503, SendUnknown},
		{302, SendUnknown},
		{600, SendUnknown},
		{-1, SendUnknown},
	}
	for _, c := range cases {
		if got := SendOutcome(c.status); got != c.want {
			t.Errorf("SendOutcome(%d) = %q, want %q", c.status, got, c.want)
		}
	}
	for st, want := range map[SendState][2]bool{
		SendSending: {false, true}, SendSent: {false, false}, SendRetry: {true, false}, SendUnknown: {false, true},
	} {
		if Resendable(st) != want[0] || OperatorRetryable(st) != want[1] {
			t.Errorf("%s: Resendable %v OperatorRetryable %v, want %v", st, Resendable(st), OperatorRetryable(st), want)
		}
	}
}

func TestAcceptCurrency(t *testing.T) {
	for code, want := range map[string]bool{"USD": true, "usd": false, "EUR": false, "": false, "GBP": false} {
		if AcceptCurrency(code) != want {
			t.Errorf("AcceptCurrency(%q) = %v", code, !want)
		}
	}
}

func TestReconcile(t *testing.T) {
	g := ReconcileGrace
	cases := []struct {
		st    SendState
		found bool
		since time.Duration
		want  SendState
	}{
		{SendUnknown, true, 0, SendSent},
		{SendSending, true, time.Minute, SendSent},
		{SendUnknown, false, g - time.Second, ""},
		{SendUnknown, false, g, SendRetry},
		{SendSending, false, 2 * g, SendRetry},
		{SendRetry, true, 2 * g, ""},
		{SendSent, false, 2 * g, ""},
	}
	for _, c := range cases {
		if got := Reconcile(c.st, c.found, c.since); got != c.want {
			t.Errorf("Reconcile(%s, %v, %s) = %q, want %q", c.st, c.found, c.since, got, c.want)
		}
	}
}

// TestBillableLimit is the cap ruling (design section 2.1): a raise takes
// effect at once, a lowering too but never un-bills what was already
// billable; the most a month bills is max(the cap at its end, the billable
// usage accrued when the cap was lowered).
func TestBillableLimit(t *testing.T) {
	start := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	at := func(d int) time.Time { return start.AddDate(0, 0, d) }
	cases := []struct {
		name    string
		changes []CapChange
		current int64
		owed    int64
		want    int64
	}{
		{"no changes", nil, 5000, 12000, 5000},
		{"owed under the cap", nil, 10000, 3000, 3000},
		{"$0 from day one bills nothing", []CapChange{{at(-5), 10000, 0, 0}}, 0, 12000, 0},
		{
			"a raise for a second binds nobody",
			[]CapChange{{at(-5), 10000, 0, 0}, {at(10), 0, 500000, 4000}, {at(10).Add(time.Second), 500000, 0, 4000}},
			0, 12000, 0,
		},
		{"a lowering at the month's end erases nothing", []CapChange{{end.Add(-time.Minute), 10000, 0, 9000}}, 0, 9000, 9000},
		{"a lowering keeps what was billable then", []CapChange{{at(10), 10000, 1000, 3000}}, 1000, 12000, 3000},
		{"a lowering applies at once to what follows", []CapChange{{at(10), 10000, 5000, 1000}}, 5000, 12000, 5000},
		{"a raise applies at once", []CapChange{{at(10), 2000, 9000, 2000}}, 9000, 12000, 9000},
		{"a raise bills only the usage after it", []CapChange{{at(-5), 10000, 0, 0}, {at(20), 0, 9000, 3000}}, 9000, 5000, 2000},
		{"raised then lowered", []CapChange{{at(5), 2000, 9000, 2000}, {at(20), 9000, 1000, 6000}}, 1000, 12000, 6000},
		{"lowered after the month", []CapChange{{at(35), 10000, 0, 0}}, 0, 12000, 10000},
		{"raised after the month", []CapChange{{at(35), 1000, 9000, 0}}, 9000, 12000, 1000},
		{"changed before the month", []CapChange{{at(-5), 10000, 2000, 0}}, 2000, 12000, 2000},
	}
	for _, c := range cases {
		if got := BillableLimit(c.changes, c.current, start, end, c.owed); got != c.want {
			t.Errorf("%s: BillableLimit = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestCheckAutoTopUp(t *testing.T) {
	cases := []struct {
		in   AutoTopUpInput
		want string
	}{
		{AutoTopUpInput{CapCents: 10000, Cents: 2500}, ""},
		{AutoTopUpInput{CapCents: 10000, MonthCents: 7500, Cents: 2500}, ""},
		{AutoTopUpInput{CapCents: 10000, MonthCents: 7600, Cents: 2500}, "cap_reached"},
		{AutoTopUpInput{CapCents: 0, Cents: 100}, "cap_reached"},
		{AutoTopUpInput{Held: true, CapCents: 10000, Cents: 100}, "account_held"},
		{AutoTopUpInput{Closed: true, Held: true, CapCents: 10000, Cents: 100}, "account_closed"},
	}
	for _, c := range cases {
		got := ""
		if r := CheckAutoTopUp(c.in); r != nil {
			got = r.Code
		}
		if got != c.want {
			t.Errorf("CheckAutoTopUp(%+v) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestRefundShield: a refund shields only the debt it left, once.
func TestRefundShield(t *testing.T) {
	for _, c := range []struct {
		name                string
		before, after, want int64
	}{
		{"unspent top-up refunded: no debt, no shield", 2500, 0, 0},
		{"spent top-up refunded: its debt shielded", 0, -2500, 2500},
		{"half spent", 1000, -1500, 1500},
		{"debt before stays owed", -500, -3000, 2500},
		{"a month refund with its write-off: nothing left", -300, -300, 0},
		{"credit restored: nothing", -100, 400, 0},
	} {
		if got := RefundShield(c.before, c.after); got != c.want {
			t.Errorf("%s: RefundShield(%d, %d) = %d, want %d", c.name, c.before, c.after, got, c.want)
		}
	}
	for _, c := range []struct{ shielded, restored, want int64 }{{2500, 2500, 2500}, {1000, 2500, 1000}, {2500, 700, 700}, {0, 2500, 0}, {-5, 10, 0}} {
		if got := Unshield(c.shielded, c.restored); got != c.want {
			t.Errorf("Unshield(%d, %d) = %d, want %d", c.shielded, c.restored, got, c.want)
		}
	}
}

// TestFinalChargeFailed: a final charge is written off only on a definite
// failure (declined, or refused with nothing charged); sent or unclear
// waits for its webhook or the reconcile pass.
func TestFinalChargeFailed(t *testing.T) {
	cases := []struct {
		status string
		st     SendState
		want   bool
	}{
		{"failed", SendSent, true},
		{"pending", SendRetry, true},
		{"pending", SendSent, false},
		{"pending", SendUnknown, false},
		{"pending", SendSending, false},
		{"paid", SendSent, false},
		{"written_off", SendRetry, false},
	}
	for _, c := range cases {
		if got := FinalChargeFailed(c.status, c.st); got != c.want {
			t.Errorf("FinalChargeFailed(%s, %s) = %v, want %v", c.status, c.st, got, c.want)
		}
	}
}
