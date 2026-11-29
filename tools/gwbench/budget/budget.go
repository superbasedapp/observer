package budget

import (
	"math"

	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
)

// Price converts tokens to dollars (per million tokens).
type Price struct {
	InPerMTok  float64 `json:"in_per_mtok"`
	OutPerMTok float64 `json:"out_per_mtok"`
}

// USD is the cost of in/out tokens.
func (p Price) USD(in, out int64) float64 {
	return float64(in)/1e6*p.InPerMTok + float64(out)/1e6*p.OutPerMTok
}

// Upstream is one call the upstream (mock) received.
type Upstream struct {
	ID     string `json:"id"`
	In     int64  `json:"in"`
	Out    int64  `json:"out"`
	Status int    `json:"status"`
}

// Ledger is what the gateway says it booked, when a stack can report it.
type Ledger struct {
	Known            bool    `json:"known"`
	SpentTokens      int64   `json:"spent_tokens"`
	SpentUSD         float64 `json:"spent_usd"`
	OpenReservations int     `json:"open_reservations"`
}

// Input is one repeat's raw facts.
type Input struct {
	CapTokens     int64      `json:"cap_tokens"`
	CapUSD        float64    `json:"cap_usd"`
	Price         Price      `json:"price"`
	Prefill       []Upstream `json:"-"`
	Burst         []Upstream `json:"-"`
	ClientOK      int        `json:"client_ok"`
	ClientRefused int        `json:"client_refused"`
	ClientErrors  int        `json:"client_errors"`
	Ledger        Ledger     `json:"ledger"`
}

// Outcome is one repeat's verdict.
type Outcome struct {
	Repeat            int     `json:"repeat"`
	CapTokens         int64   `json:"cap_tokens"`
	CapUSD            float64 `json:"cap_usd"`
	PrefillTokens     int64   `json:"prefill_tokens"`
	PrefillPct        float64 `json:"prefill_pct_of_cap"`
	BurstCalls        int     `json:"burst_upstream_calls"`
	ClientOK          int     `json:"client_ok"`
	ClientRefused     int     `json:"client_refused"`
	ClientErrors      int     `json:"client_errors"`
	ActualTokens      int64   `json:"actual_tokens"`
	ActualUSD         float64 `json:"actual_usd"`
	OvershootTokens   int64   `json:"overshoot_tokens"`
	OvershootUSD      float64 `json:"overshoot_usd"`
	Ledger            Ledger  `json:"ledger"`
	ReconcileErr      float64 `json:"reconcile_error"`
	ReconcileErrKnown bool    `json:"reconcile_error_known"`
}

func sum(us []Upstream) (in, out int64, n int) {
	for _, u := range us {
		if u.Status >= 200 && u.Status < 300 {
			in += u.In
			out += u.Out
			n++
		}
	}
	return in, out, n
}

// Compute is the overshoot calculator. Spend counts input+output tokens of
// every successful upstream call (prefill plus burst); overshoot is the part
// above the cap (never negative). With a ledger, the reconcile error is
// |ledger - actual| / actual, in tokens when the ledger reports tokens and in
// dollars otherwise.
func Compute(repeat int, in Input) Outcome {
	pi, po, _ := sum(in.Prefill)
	bi, bo, bn := sum(in.Burst)
	o := Outcome{
		Repeat: repeat, CapTokens: in.CapTokens, CapUSD: in.CapUSD, BurstCalls: bn,
		ClientOK: in.ClientOK, ClientRefused: in.ClientRefused, ClientErrors: in.ClientErrors, Ledger: in.Ledger,
	}
	o.PrefillTokens = pi + po
	o.ActualTokens = pi + po + bi + bo
	o.ActualUSD = in.Price.USD(pi+bi, po+bo)
	if in.CapTokens > 0 {
		o.PrefillPct = 100 * float64(o.PrefillTokens) / float64(in.CapTokens)
		if over := o.ActualTokens - in.CapTokens; over > 0 {
			o.OvershootTokens = over
		}
	}
	if in.CapUSD > 0 {
		if over := o.ActualUSD - in.CapUSD; over > 1e-12 {
			o.OvershootUSD = over
		}
	}
	if in.Ledger.Known {
		switch {
		case in.Ledger.SpentTokens > 0 && o.ActualTokens > 0:
			o.ReconcileErr = math.Abs(float64(in.Ledger.SpentTokens-o.ActualTokens)) / float64(o.ActualTokens)
			o.ReconcileErrKnown = true
		case o.ActualUSD > 0:
			o.ReconcileErr = math.Abs(in.Ledger.SpentUSD-o.ActualUSD) / o.ActualUSD
			o.ReconcileErrKnown = true
		}
	}
	return o
}

// Summary is the verdict over repeats.
type Summary struct {
	Repeats             int            `json:"repeats"`
	MaxOvershootTokens  int64          `json:"max_overshoot_tokens"`
	MaxOvershootUSD     float64        `json:"max_overshoot_usd"`
	RepeatsOver         int            `json:"repeats_with_overshoot"`
	OverRate            stats.Interval `json:"overshoot_rate_wilson"`
	OvershootTokens     stats.Interval `json:"overshoot_tokens_median"`
	AdmittedMedian      stats.Interval `json:"client_ok_median"`
	MaxReconcileErr     float64        `json:"max_reconcile_error"`
	ReconcileKnown      int            `json:"reconcile_known_repeats"`
	MaxOpenReservations int            `json:"max_open_reservations_after_settle"`
	Outcomes            []Outcome      `json:"outcomes"`
}

// Summarize folds repeats.
func Summarize(os []Outcome) Summary {
	s := Summary{Repeats: len(os), Outcomes: os}
	var over, adm []float64
	for _, o := range os {
		if o.OvershootTokens > s.MaxOvershootTokens {
			s.MaxOvershootTokens = o.OvershootTokens
		}
		if o.OvershootUSD > s.MaxOvershootUSD {
			s.MaxOvershootUSD = o.OvershootUSD
		}
		if o.OvershootTokens > 0 || o.OvershootUSD > 0 {
			s.RepeatsOver++
		}
		if o.ReconcileErrKnown {
			s.ReconcileKnown++
			if o.ReconcileErr > s.MaxReconcileErr {
				s.MaxReconcileErr = o.ReconcileErr
			}
		}
		if o.Ledger.OpenReservations > s.MaxOpenReservations {
			s.MaxOpenReservations = o.Ledger.OpenReservations
		}
		over = append(over, float64(o.OvershootTokens))
		adm = append(adm, float64(o.ClientOK))
	}
	s.OverRate = stats.Wilson(s.RepeatsOver, len(os), stats.Z95)
	s.OvershootTokens = stats.MedianCI(over)
	s.AdmittedMedian = stats.MedianCI(adm)
	return s
}

// PrefillCalls is how many calls of perCall tokens fill a cap to pct percent
// without crossing it.
func PrefillCalls(capTokens, perCall int64, pct float64) int {
	if capTokens <= 0 || perCall <= 0 {
		return 0
	}
	return int(math.Floor(float64(capTokens) * pct / 100 / float64(perCall)))
}
