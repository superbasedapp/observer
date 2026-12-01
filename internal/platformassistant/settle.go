package platformassistant

import "github.com/marmutapp/superbased-observer/internal/reserve"

// Usage is a turn's real token usage as the harness gateway reported it
// (harness.TurnUsage): uncached prompt tokens, output, cache reads and
// writes, the number of provider calls and the largest call's prompt.
type Usage struct {
	Input      int64
	Output     int64
	CacheRead  int64
	CacheWrite int64
	Calls      int
	MaxPrompt  int64
	// UnmeteredCalls counts calls the gateway forwarded but never saw a final
	// usage for (booked at their worst case there).
	UnmeteredCalls int
}

// Cost prices u at p (USD). A turn whose largest call's prompt passed the
// entry's long-context threshold is priced at the long-context tier in
// whole (the report carries only the largest call's prompt, so the whole
// turn is priced at the dearer tier: never an under-count).
func (u Usage) Cost(p Price) float64 {
	usd := (float64(u.Input)*p.InPerMTok + float64(u.Output)*p.OutPerMTok +
		float64(u.CacheRead)*p.CacheReadPerMTok + float64(u.CacheWrite)*p.CacheWritePerMTok) / 1_000_000
	if p.LongContextTokens > 0 && u.MaxPrompt > p.LongContextTokens && p.LongContextFactor > 1 {
		usd *= p.LongContextFactor
	}
	return usd
}

// unpriced reports whether p cannot price a turn (a hold that did not come
// from Reserve carries the zero price).
func (p Price) unpriced() bool { return p.InPerMTok <= 0 || p.OutPerMTok <= 0 }

// empty reports whether u counts nothing: no call reached the model.
func (u Usage) empty() bool {
	return u.Input <= 0 && u.Output <= 0 && u.CacheRead <= 0 && u.CacheWrite <= 0 && u.Calls <= 0
}

// closeRule is one row of closeRules: how a turn's report closes its hold.
type closeRule struct {
	name  string
	match func(u *Usage, p Price) bool
	close func(u *Usage, p Price) reserve.Close
}

// The close rule names.
const (
	CloseLost     = "usage_lost_keeps_worst_case"
	CloseUnpriced = "unpriced_keeps_worst_case"
	CloseNoModel  = "no_model_call_releases"
	CloseSettle   = "usage_settles"
	// CloseUnmetered keeps the worst case when a forwarded call's usage
	// never came (the gateway could not say what it cost).
	CloseUnmetered = "unmetered_call_keeps_worst_case"
)

// closeRules decide, top down, how a turn closes its hold:
//
//   - no usage report (the gateway did not send one: a budget stop, a
//     crash, a lost answer) keeps the worst case booked, the
//     never-under-count direction; the question counts;
//   - a report with an unmetered call (forwarded, its final usage never
//     came: a timeout, a cut stream) keeps the worst case: it is never
//     released and never settles below the reservation;
//   - a hold with no price (one that did not come from Reserve) keeps the
//     worst case too: it could only book $0;
//   - a report that counts nothing (no call reached the model) releases
//     the hold: it costs the org neither money nor a question;
//   - else the usage is priced at list price and booked.
var closeRules = []closeRule{
	{name: CloseLost, match: func(u *Usage, _ Price) bool { return u == nil }, close: func(*Usage, Price) reserve.Close {
		return reserve.Close{Outcome: reserve.OutcomeReconcile}
	}},
	{name: CloseUnmetered, match: func(u *Usage, _ Price) bool { return u.UnmeteredCalls > 0 }, close: func(*Usage, Price) reserve.Close {
		return reserve.Close{Outcome: reserve.OutcomeReconcile}
	}},
	{name: CloseNoModel, match: func(u *Usage, _ Price) bool { return u.empty() }, close: func(*Usage, Price) reserve.Close {
		return reserve.Close{Outcome: reserve.OutcomeRelease}
	}},
	{name: CloseUnpriced, match: func(_ *Usage, p Price) bool { return p.unpriced() }, close: func(*Usage, Price) reserve.Close {
		return reserve.Close{Outcome: reserve.OutcomeReconcile}
	}},
	{name: CloseSettle, match: func(*Usage, Price) bool { return true }, close: func(u *Usage, p Price) reserve.Close {
		return reserve.Close{Outcome: reserve.OutcomeSettle, Actual: u.Cost(p)}
	}},
}

// CloseFor returns how a turn's report closes its hold, and the rule.
func CloseFor(u *Usage, p Price) (reserve.Close, string) {
	for _, r := range closeRules {
		if r.match(u, p) {
			return r.close(u, p), r.name
		}
	}
	return reserve.Close{Outcome: reserve.OutcomeReconcile}, CloseLost
}
