package autoroute

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/load"
	"github.com/marmutapp/superbased-observer/tools/gwbench/mock"
	"github.com/marmutapp/superbased-observer/tools/gwbench/timeline"
)

func TestUsageFromBodyNetsCacheReads(t *testing.T) {
	for _, tc := range []struct {
		name  string
		d     timeline.Dialect
		body  string
		model string
		want  Usage
		seen  bool
		cont  bool
	}{
		{
			"chat gross prompt", timeline.OpenAIChat,
			`{"model":"m1","choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":100,"completion_tokens":7,"prompt_tokens_details":{"cached_tokens":60}}}`,
			"m1",
			Usage{Input: 40, Output: 7, CacheRead: 60},
			true, true,
		},
		{
			"responses gross input", timeline.OpenAIResponses,
			`{"model":"m2","output":[{"content":[{"text":"hi"}]}],"usage":{"input_tokens":50,"output_tokens":5,"input_tokens_details":{"cached_tokens":10}}}`,
			"m2",
			Usage{Input: 40, Output: 5, CacheRead: 10},
			true, true,
		},
		{
			"anthropic net input", timeline.Anthropic,
			`{"model":"m3","content":[{"text":"hi"}],"usage":{"input_tokens":12,"output_tokens":3,"cache_read_input_tokens":900,"cache_creation_input_tokens":40}}`,
			"m3",
			Usage{Input: 12, Output: 3, CacheRead: 900, CacheWrite: 40},
			true, true,
		},
		{"no usage", timeline.OpenAIChat, `{"model":"m4","choices":[{"message":{"content":""}}]}`, "m4", Usage{}, false, false},
		{"not json", timeline.OpenAIChat, `<html>`, "", Usage{}, false, false},
	} {
		model, u, seen, cont := UsageFromBody(tc.d, []byte(tc.body))
		if model != tc.model || u != tc.want || seen != tc.seen || cont != tc.cont {
			t.Errorf("%s: (%q, %+v, %v, %v)", tc.name, model, u, seen, cont)
		}
	}
}

func TestParseServerTiming(t *testing.T) {
	for _, tc := range []struct {
		values []string
		metric string
		want   float64
		ok     bool
	}{
		{[]string{"route;dur=0.125"}, "route", 0.125, true},
		{[]string{"db;dur=4, route;desc=\"plan\";dur=1.5"}, "route", 1.5, true},
		{[]string{"cache;dur=2", "Route;DUR=3"}, "route", 3, true},
		{[]string{"route"}, "route", 0, false},
		{[]string{"route;dur=x"}, "route", 0, false},
		{[]string{"db;dur=4"}, "route", 0, false},
		{nil, "route", 0, false},
	} {
		got, ok := ParseServerTiming(tc.values, tc.metric)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%v: (%v, %v)", tc.values, got, ok)
		}
	}
}

// Do against the real mock: a stream's TTFT sits after the first-byte
// delay, the model is read from the stream, and the mock's log names the
// request id.
func TestDoAgainstMock(t *testing.T) {
	cfg := mock.Defaults()
	cfg.FirstByteDelay = 30 * time.Millisecond
	srv := httptest.NewServer(mock.New(cfg))
	defer srv.Close()
	ctx := context.Background()
	c := NewClient(4)
	m := Mock{Name: "a", URL: srv.URL}
	tr, err := NewTracker(ctx, c, []Mock{m})
	if err != nil {
		t.Fatal(err)
	}
	for _, stream := range []bool{true, false} {
		b, err := load.NewBody(timeline.OpenAIChat, "mock-x", "hello there", 32, stream)
		if err != nil {
			t.Fatal(err)
		}
		id := load.RequestID(1, map[bool]int{true: 1, false: 2}[stream])
		r := Do(ctx, c, Call{URL: srv.URL + "/v1/chat/completions", Dialect: timeline.OpenAIChat, Body: b.For(id), TimingHeader: "Server-Timing", TimingMetric: "route"})
		if !r.OK || r.Model != "mock-x" || r.TTFT < 30*time.Millisecond || r.HasDecision || r.StandIn || !r.UsageSeen || r.Usage.Output != 256 {
			t.Fatalf("stream=%v: %+v", stream, r)
		}
		if err := tr.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if tr.Served(id) != "a" || len(tr.Entries(id)) != 1 {
			t.Fatalf("stream=%v: tracker %q %v", stream, tr.Served(id), tr.Entries(id))
		}
	}
	// The control route moves the delay and the next call sees it.
	if err := m.SetFirstByteDelay(ctx, c, 80*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	b, _ := load.NewBody(timeline.OpenAIChat, "mock-x", "hi", 8, true)
	if r := Do(ctx, c, Call{URL: srv.URL + "/v1/chat/completions", Dialect: timeline.OpenAIChat, Body: b.For(load.RequestID(1, 3))}); r.TTFT < 80*time.Millisecond {
		t.Fatalf("raised delay not seen: %v", r.TTFT)
	}
	// A refusal is not OK and names its status.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer bad.Close()
	if r := Do(ctx, c, Call{URL: bad.URL, Dialect: timeline.OpenAIChat, Body: []byte(`{}`)}); r.OK || r.Status != 503 || r.Err != "http_503" {
		t.Fatalf("refusal %+v", r)
	}
}
