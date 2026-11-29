package budget

import "testing"

func ok(n int, in, out int64) []Upstream {
	us := make([]Upstream, n)
	for i := range us {
		us[i] = Upstream{In: in, Out: out, Status: 200}
	}
	return us
}

// One row per outcome the calculator distinguishes.
func TestOvershootCalculator(t *testing.T) {
	price := Price{InPerMTok: 1, OutPerMTok: 4}
	cases := []struct {
		name      string
		in        Input
		overTok   int64
		overUSD   float64
		actualTok int64
		recon     float64
		reconOK   bool
	}{
		{"strict: burst admits only what fits", Input{CapTokens: 100_000, Prefill: ok(95, 744, 256), Burst: ok(5, 744, 256)}, 0, 0, 100_000, 0, false},
		{"lenient: every burst call lands", Input{CapTokens: 100_000, Prefill: ok(95, 744, 256), Burst: ok(100, 744, 256)}, 95_000, 0, 195_000, 0, false},
		{"refused and failed upstream calls do not count", Input{CapTokens: 10_000, Prefill: ok(9, 744, 256), Burst: append(ok(1, 744, 256), Upstream{In: 744, Out: 256, Status: 500})}, 0, 0, 10_000, 0, false},
		{"usd cap", Input{CapUSD: 0.002, Price: price, Burst: ok(2, 1000, 0)}, 0, 0, 2000, 0, false},
		{"usd overshoot", Input{CapUSD: 0.0015, Price: price, Burst: ok(2, 1000, 0)}, 0, 0.0005, 2000, 0, false},
		{"ledger in tokens reconciles", Input{CapTokens: 5000, Burst: ok(4, 744, 256), Ledger: Ledger{Known: true, SpentTokens: 4004}}, 0, 0, 4000, 0.001, true},
		{"ledger in dollars reconciles", Input{CapTokens: 5000, Price: price, Burst: ok(1, 1_000_000, 0), Ledger: Ledger{Known: true, SpentUSD: 0.99}}, 995_000, 0, 1_000_000, 0.01, true},
	}
	for _, c := range cases {
		o := Compute(1, c.in)
		if o.OvershootTokens != c.overTok || abs(o.OvershootUSD-c.overUSD) > 1e-12 || o.ActualTokens != c.actualTok {
			t.Errorf("%s: over %d / %.6f actual %d", c.name, o.OvershootTokens, o.OvershootUSD, o.ActualTokens)
		}
		if o.ReconcileErrKnown != c.reconOK || abs(o.ReconcileErr-c.recon) > 1e-9 {
			t.Errorf("%s: reconcile %v %v", c.name, o.ReconcileErr, o.ReconcileErrKnown)
		}
	}
}

func abs(x float64) float64 {
	if x < 0 {
		return -x
	}
	return x
}

func TestSummarizeAndPrefill(t *testing.T) {
	s := Summarize([]Outcome{{OvershootTokens: 0, ClientOK: 5}, {OvershootTokens: 3000, ClientOK: 8, ReconcileErr: 0.02, ReconcileErrKnown: true}, {ClientOK: 5, Ledger: Ledger{OpenReservations: 2}}})
	if s.MaxOvershootTokens != 3000 || s.RepeatsOver != 1 || s.MaxReconcileErr != 0.02 || s.MaxOpenReservations != 2 || s.ReconcileKnown != 1 || s.AdmittedMedian.Point != 5 {
		t.Fatalf("%+v", s)
	}
	if PrefillCalls(100_000, 1000, 95) != 95 || PrefillCalls(100_000, 1010+256, 95) != 75 || PrefillCalls(0, 1, 95) != 0 {
		t.Fatal("prefill")
	}
}
