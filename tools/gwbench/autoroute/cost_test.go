package autoroute

import (
	"reflect"
	"strings"
	"testing"
)

var testPrices = PriceTable{
	"frontier": {InPerMTok: 10, OutPerMTok: 40, CacheReadPerMTok: 1, CacheWritePerMTok: 12.5},
	"small":    {InPerMTok: 1, OutPerMTok: 4},
}

func TestAccount(t *testing.T) {
	for _, tc := range []struct {
		name     string
		attempts []Attempt
		o        Overheads
		want     Cost
	}{
		{
			name:     "final only",
			attempts: []Attempt{{Model: "frontier", Usage: Usage{Input: 1_000_000, Output: 100_000}, Final: true, Billed: true}},
			want:     Cost{InferenceUSD: 14, TotalUSD: 14, Attempts: 1},
		},
		{
			name:     "cache reads and writes",
			attempts: []Attempt{{Model: "frontier", Usage: Usage{Input: 0, Output: 0, CacheRead: 2_000_000, CacheWrite: 1_000_000}, Final: true, Billed: true}},
			want:     Cost{CacheUSD: 14.5, TotalUSD: 14.5, Attempts: 1},
		},
		{
			name: "an unbilled 500 then a billed answer",
			attempts: []Attempt{
				{Model: "small", Usage: Usage{Input: 1_000_000, Output: 1_000_000}, Status: 500},
				{Model: "frontier", Usage: Usage{Input: 1_000_000}, Status: 200, Final: true, Billed: true},
			},
			want: Cost{InferenceUSD: 10, TotalUSD: 10, Attempts: 2, Retries: 1},
		},
		{
			name: "a billed cut stream then a billed answer",
			attempts: []Attempt{
				{Model: "small", Usage: Usage{Input: 1_000_000, Output: 1_000_000}, Status: 200, Billed: true},
				{Model: "small", Usage: Usage{Input: 1_000_000}, Status: 200, Final: true, Billed: true},
			},
			want: Cost{InferenceUSD: 1, RetryUSD: 5, TotalUSD: 6, Attempts: 2, Retries: 1, BilledRetries: 1},
		},
		{
			name:     "overheads count once per request",
			attempts: []Attempt{{Model: "small", Usage: Usage{Output: 1_000_000}, Final: true, Billed: true}},
			o:        Overheads{ClassifierUSDPerRequest: 0.25, GatewayUSDPerRequest: 0.5},
			want:     Cost{InferenceUSD: 4, ClassifierUSD: 0.25, GatewayUSD: 0.5, TotalUSD: 4.75, Attempts: 1},
		},
		{
			name:     "an unpriced model is listed, not guessed",
			attempts: []Attempt{{Model: "mystery", Usage: Usage{Input: 5}, Final: true, Billed: true}},
			want:     Cost{Attempts: 1, Unpriced: []string{"mystery"}},
		},
		{
			name:     "an unpriced unbilled attempt does not make the cost incomplete",
			attempts: []Attempt{{Model: "mystery", Status: 429}, {Model: "small", Final: true, Billed: true}},
			want:     Cost{Attempts: 2, Retries: 1},
		},
		{
			name: "no answer at all",
			want: Cost{},
		},
	} {
		got := Account(tc.attempts, testPrices, tc.o)
		for _, p := range []*float64{&got.InferenceUSD, &got.CacheUSD, &got.RetryUSD, &got.TotalUSD} {
			*p = float64(int64(*p*1e9+0.5)) / 1e9
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, got, tc.want)
		}
		if got.Complete() != (len(tc.want.Unpriced) == 0) {
			t.Errorf("%s: Complete %v", tc.name, got.Complete())
		}
	}
}

func TestCostAdd(t *testing.T) {
	a := Cost{InferenceUSD: 1, RetryUSD: 2, TotalUSD: 3, Attempts: 2, Retries: 1, BilledRetries: 1, Unpriced: []string{"x"}}
	b := Cost{CacheUSD: 1, ClassifierUSD: 0.5, GatewayUSD: 0.5, TotalUSD: 2, Attempts: 1, Unpriced: []string{"x", "a"}}
	got := a.Add(b)
	want := Cost{InferenceUSD: 1, CacheUSD: 1, RetryUSD: 2, ClassifierUSD: 0.5, GatewayUSD: 0.5, TotalUSD: 5, Attempts: 3, Retries: 1, BilledRetries: 1, Unpriced: []string{"a", "x"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestAttemptsFromMock(t *testing.T) {
	final := Usage{Input: 7, Output: 3}
	for _, tc := range []struct {
		name    string
		entries []MockAttempt
		final   *Usage
		want    []Attempt
	}{
		{
			name:    "one answered attempt, client usage wins",
			entries: []MockAttempt{{ID: "1", Model: "m", Input: 9, Output: 9, Status: 200}},
			final:   &final,
			want:    []Attempt{{ID: "1", Model: "m", Usage: final, Status: 200, Billed: true, Final: true}},
		},
		{
			name: "500 and 429 unbilled, then the answer",
			entries: []MockAttempt{
				{ID: "1", Model: "s", Input: 5, Output: 5, Status: 500, Fault: "500"},
				{ID: "1", Model: "s", Input: 5, Output: 5, Status: 429, Fault: "429"},
				{ID: "1", Model: "f", Input: 5, Output: 5, Status: 200},
			},
			want: []Attempt{
				{ID: "1", Model: "s", Usage: Usage{Input: 5, Output: 5}, Status: 500},
				{ID: "1", Model: "s", Usage: Usage{Input: 5, Output: 5}, Status: 429},
				{ID: "1", Model: "f", Usage: Usage{Input: 5, Output: 5}, Status: 200, Billed: true, Final: true},
			},
		},
		{
			name: "a reset stream is billed but is not the answer",
			entries: []MockAttempt{
				{ID: "1", Model: "s", Input: 5, Output: 5, Status: 200, Fault: "reset"},
				{ID: "1", Model: "s", Input: 5, Output: 5, Status: 200},
			},
			want: []Attempt{
				{ID: "1", Model: "s", Usage: Usage{Input: 5, Output: 5}, Status: 200, Billed: true},
				{ID: "1", Model: "s", Usage: Usage{Input: 5, Output: 5}, Status: 200, Billed: true, Final: true},
			},
		},
		{
			name:    "nothing answered",
			entries: []MockAttempt{{ID: "1", Model: "s", Status: 500, Fault: "500"}},
			want:    []Attempt{{ID: "1", Model: "s", Status: 500}},
		},
	} {
		if got := AttemptsFromMock(tc.entries, tc.final); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, got, tc.want)
		}
	}
}

func TestLoadPrices(t *testing.T) {
	pt, err := LoadPrices(strings.NewReader(`{"m":{"in_per_mtok":1.5,"out_per_mtok":6,"cache_read_per_mtok":0.15}}`))
	if err != nil || pt["m"].InPerMTok != 1.5 || pt["m"].CacheReadPerMTok != 0.15 {
		t.Fatalf("%+v %v", pt, err)
	}
	if _, err := LoadPrices(strings.NewReader(`[`)); err == nil {
		t.Fatal("bad JSON")
	}
}
