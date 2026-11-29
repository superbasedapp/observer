package autoroute

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
)

// Usage is one attempt's tokens. Input is NET of cache reads: the client
// nets a gross prompt count (OpenAI's prompt_tokens includes cached tokens)
// before it lands here, so no token is priced twice.
type Usage struct {
	Input      int64 `json:"input"`
	Output     int64 `json:"output"`
	CacheRead  int64 `json:"cache_read,omitempty"`
	CacheWrite int64 `json:"cache_write,omitempty"`
}

// Price is one model's rates in USD per million tokens. The dry run uses a
// synthetic price file; a real run takes the provider's list prices of the
// run's date, recorded beside the result (rule 7).
type Price struct {
	InPerMTok         float64 `json:"in_per_mtok"`
	OutPerMTok        float64 `json:"out_per_mtok"`
	CacheReadPerMTok  float64 `json:"cache_read_per_mtok,omitempty"`
	CacheWritePerMTok float64 `json:"cache_write_per_mtok,omitempty"`
}

// PriceTable maps a model id (as the response names it) to its price.
type PriceTable map[string]Price

// LoadPrices reads a JSON object {model: Price}.
func LoadPrices(r io.Reader) (PriceTable, error) {
	var t PriceTable
	if err := json.NewDecoder(r).Decode(&t); err != nil {
		return nil, fmt.Errorf("autoroute: prices: %w", err)
	}
	return t, nil
}

// Attempt is one upstream call made for one task request.
type Attempt struct {
	ID    string `json:"id"`
	Model string `json:"model"`
	Usage Usage  `json:"usage"`
	// Status is the upstream's status for the attempt.
	Status int `json:"status"`
	// Billed is whether a provider would bill the attempt: a 429 or 5xx
	// answered before any output is not billed; an attempt that started
	// producing output and was cut is billed at its reported usage (an
	// upper bound).
	Billed bool `json:"billed"`
	// Final marks the attempt whose answer the client received.
	Final bool `json:"final"`
}

// Overheads are the per-request costs that are not tokens of the answer.
type Overheads struct {
	// ClassifierUSDPerRequest is a router's classifier cost per routed
	// request (0 for a deterministic planner with no model in the loop; set
	// it to model a router that calls one).
	ClassifierUSDPerRequest float64 `json:"classifier_usd_per_request"`
	// GatewayUSDPerRequest is the gateway's own cost per request (a hosted
	// fee, or self-hosted infrastructure amortized per request; 0 when not
	// modelled, and stated as such).
	GatewayUSDPerRequest float64 `json:"gateway_usd_per_request"`
}

// Cost is one request's (or one arm's summed) cost, split by source. Every
// field is present in the output even when zero, so a reader sees that the
// source was counted, not forgotten.
type Cost struct {
	InferenceUSD  float64  `json:"inference_usd"`
	CacheUSD      float64  `json:"cache_usd"`
	RetryUSD      float64  `json:"retry_usd"`
	ClassifierUSD float64  `json:"classifier_usd"`
	GatewayUSD    float64  `json:"gateway_usd"`
	TotalUSD      float64  `json:"total_usd"`
	Attempts      int      `json:"attempts"`
	Retries       int      `json:"retries"`
	BilledRetries int      `json:"billed_retries"`
	Unpriced      []string `json:"unpriced_models,omitempty"`
}

// Complete reports whether every attempt's model had a price.
func (c Cost) Complete() bool { return len(c.Unpriced) == 0 }

func (p Price) tokens(u Usage) float64 {
	return float64(u.Input)/1e6*p.InPerMTok + float64(u.Output)/1e6*p.OutPerMTok
}

func (p Price) cache(u Usage) float64 {
	return float64(u.CacheRead)/1e6*p.CacheReadPerMTok + float64(u.CacheWrite)/1e6*p.CacheWritePerMTok
}

// Account prices one request's attempts:
//   - inference: the final attempt's input and output tokens;
//   - cache: the final attempt's cache reads and writes;
//   - retry: every billed non-final attempt, all of its tokens (cache
//     included); an unbilled one (a 429 or 5xx before output) is counted in
//     Retries but costs 0;
//   - classifier and gateway: the per-request overheads, once per request.
//
// A model with no price is listed in Unpriced and contributes 0, so the
// verdict can refuse an incomplete total instead of under-counting.
func Account(attempts []Attempt, prices PriceTable, o Overheads) Cost {
	c := Cost{ClassifierUSD: o.ClassifierUSDPerRequest, GatewayUSD: o.GatewayUSDPerRequest, Attempts: len(attempts)}
	unpriced := map[string]bool{}
	for _, a := range attempts {
		p, ok := prices[a.Model]
		if !ok && (a.Final || a.Billed) {
			unpriced[a.Model] = true
		}
		switch {
		case a.Final:
			c.InferenceUSD += p.tokens(a.Usage)
			c.CacheUSD += p.cache(a.Usage)
		default:
			c.Retries++
			if a.Billed {
				c.BilledRetries++
				c.RetryUSD += p.tokens(a.Usage) + p.cache(a.Usage)
			}
		}
	}
	for m := range unpriced {
		c.Unpriced = append(c.Unpriced, m)
	}
	sort.Strings(c.Unpriced)
	c.TotalUSD = c.InferenceUSD + c.CacheUSD + c.RetryUSD + c.ClassifierUSD + c.GatewayUSD
	return c
}

// Add sums two costs (an arm's total over its requests).
func (c Cost) Add(o Cost) Cost {
	out := Cost{
		InferenceUSD: c.InferenceUSD + o.InferenceUSD, CacheUSD: c.CacheUSD + o.CacheUSD, RetryUSD: c.RetryUSD + o.RetryUSD,
		ClassifierUSD: c.ClassifierUSD + o.ClassifierUSD, GatewayUSD: c.GatewayUSD + o.GatewayUSD, TotalUSD: c.TotalUSD + o.TotalUSD,
		Attempts: c.Attempts + o.Attempts, Retries: c.Retries + o.Retries, BilledRetries: c.BilledRetries + o.BilledRetries,
	}
	seen := map[string]bool{}
	for _, m := range append(append([]string(nil), c.Unpriced...), o.Unpriced...) {
		if !seen[m] {
			seen[m] = true
			out.Unpriced = append(out.Unpriced, m)
		}
	}
	sort.Strings(out.Unpriced)
	return out
}

// MockAttempt is one entry of the mock's request log, reduced to what the
// accounting reads.
type MockAttempt struct {
	ID     string
	Model  string
	Input  int64
	Output int64
	Status int
	Fault  string
}

// AttemptsFromMock turns the mock's log entries for ONE request id (in
// receipt order) into attempts. The answering attempt is the last one the
// mock answered 200 with no fault; when the client's own view of the final
// usage is known (final != nil) it replaces the log's estimate for that
// attempt. A 429 or 500 is not billed; a "reset" (the stream started, then
// the connection was cut) is billed at the log's usage.
func AttemptsFromMock(entries []MockAttempt, final *Usage) []Attempt {
	out := make([]Attempt, 0, len(entries))
	last := -1
	for i, e := range entries {
		if e.Status == 200 && e.Fault == "" {
			last = i
		}
	}
	for i, e := range entries {
		a := Attempt{ID: e.ID, Model: e.Model, Status: e.Status, Usage: Usage{Input: e.Input, Output: e.Output}}
		switch {
		case i == last:
			a.Final, a.Billed = true, true
			if final != nil {
				a.Usage = *final
			}
		case e.Status == 200:
			a.Billed = true
		}
		out = append(out, a)
	}
	return out
}
