package chaos

import (
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/load"
	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
)

// Outcome names what one request got.
type Outcome string

// Outcomes, decided by the first matching row of outcomeRules.
const (
	Served    Outcome = "served"    // 2xx with content: forwarded (fail-open while the store is down)
	Refused   Outcome = "refused"   // a typed HTTP refusal (4xx/5xx): fail-closed
	Transport Outcome = "transport" // no HTTP answer at all (refused, reset, timeout)
	Broken    Outcome = "broken"    // 2xx but no content, or a stream error
)

var outcomeRules = []struct {
	match func(r load.Record) bool
	out   Outcome
}{
	{func(r load.Record) bool { return r.Status == 0 }, Transport},
	{func(r load.Record) bool { return r.OK }, Served},
	{func(r load.Record) bool { return r.Status >= 400 }, Refused},
	{func(load.Record) bool { return true }, Broken},
}

// OutcomeOf classifies one record.
func OutcomeOf(r load.Record) Outcome {
	for _, row := range outcomeRules {
		if row.match(r) {
			return row.out
		}
	}
	return Broken
}

// Phase is a slice of the run.
type Phase struct {
	Requests     int             `json:"requests"`
	Outcomes     map[Outcome]int `json:"outcomes"`
	Statuses     map[int]int     `json:"statuses"`
	RefusalP99Ms float64         `json:"refusal_p99_ms"`
	ServedP99Ms  float64         `json:"served_p99_ms"`
}

// Result is a chaos run's verdict.
type Result struct {
	FaultAtSec   float64 `json:"fault_at_sec"`
	RecoverAtSec float64 `json:"recover_at_sec"`
	Before       Phase   `json:"before"`
	During       Phase   `json:"during"`
	After        Phase   `json:"after"`
	// FailOpenRate is the share of requests scheduled while the fault was in
	// force that were served anyway; FailClosedRate the share refused with a
	// typed answer.
	FailOpenRate   stats.Interval `json:"fail_open_rate_wilson"`
	FailClosedRate stats.Interval `json:"fail_closed_rate_wilson"`
	// RecoverySec is from the recover action to the first served request
	// after the last unserved one; -1 if the run never recovered.
	RecoverySec float64 `json:"recovery_sec"`
}

// Classify splits measured records (warm-up excluded) by their scheduled
// time into before/during/after the fault window.
func Classify(recs []load.Record, faultAt, recoverAt time.Duration) Result {
	res := Result{FaultAtSec: faultAt.Seconds(), RecoverAtSec: recoverAt.Seconds()}
	type acc struct {
		p        *Phase
		refusals *stats.Histogram
		served   *stats.Histogram
	}
	mk := func(p *Phase) acc {
		p.Outcomes, p.Statuses = map[Outcome]int{}, map[int]int{}
		return acc{p, stats.NewHistogram(), stats.NewHistogram()}
	}
	before, during, after := mk(&res.Before), mk(&res.During), mk(&res.After)
	var lastBad, firstGoodAfter int64 = -1, -1
	for _, r := range recs {
		if r.Warmup {
			continue
		}
		at := time.Duration(r.SchedNs)
		a := before
		switch {
		case at >= recoverAt:
			a = after
		case at >= faultAt:
			a = during
		}
		o := OutcomeOf(r)
		a.p.Requests++
		a.p.Outcomes[o]++
		a.p.Statuses[r.Status]++
		switch o {
		case Refused:
			a.refusals.Record(r.EndNs)
		case Served:
			a.served.Record(r.EndNs)
		}
		if at >= recoverAt && o != Served && r.SchedNs > lastBad {
			lastBad = r.SchedNs
		}
	}
	for _, a := range []acc{before, during, after} {
		a.p.RefusalP99Ms = float64(a.refusals.Percentile(99)) / 1e6
		a.p.ServedP99Ms = float64(a.served.Percentile(99)) / 1e6
	}
	for _, r := range recs {
		if r.Warmup || time.Duration(r.SchedNs) < recoverAt || OutcomeOf(r) != Served || r.SchedNs <= lastBad {
			continue
		}
		if firstGoodAfter < 0 || r.SchedNs < firstGoodAfter {
			firstGoodAfter = r.SchedNs
		}
	}
	switch {
	case firstGoodAfter < 0:
		res.RecoverySec = -1
	default:
		res.RecoverySec = (time.Duration(firstGoodAfter) - recoverAt).Seconds()
	}
	n := res.During.Requests
	res.FailOpenRate = stats.Wilson(res.During.Outcomes[Served], n, stats.Z95)
	res.FailClosedRate = stats.Wilson(res.During.Outcomes[Refused], n, stats.Z95)
	return res
}
