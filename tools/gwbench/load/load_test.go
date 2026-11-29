package load

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/mock"
	"github.com/marmutapp/superbased-observer/tools/gwbench/timeline"
)

func TestScheduleIsFixedAndRateTrue(t *testing.T) {
	c := Schedule(Constant, 100, time.Second, 1)
	if len(c) != 100 || c[1]-c[0] != 10*time.Millisecond || c[99] != 990*time.Millisecond {
		t.Fatalf("constant schedule: n=%d", len(c))
	}
	a := Schedule(Poisson, 1000, 10*time.Second, 7)
	b := Schedule(Poisson, 1000, 10*time.Second, 7)
	if len(a) != len(b) || a[500] != b[500] {
		t.Fatal("poisson schedule must be deterministic for a seed")
	}
	if len(a) < 9600 || len(a) > 10400 {
		t.Fatalf("poisson count %d, want ~10000", len(a))
	}
	if Schedule(Constant, 0, time.Second, 1) != nil {
		t.Fatal("zero rate")
	}
}

// The acceptance row: arrivals do not wait for responses. The server holds
// every response for 400 ms; at 200 rps for 300 ms all 60 requests must
// arrive at the server before the first response is released.
func TestArrivalsAreIndependentOfResponses(t *testing.T) {
	var mu sync.Mutex
	var arrivals []time.Time
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		arrivals = append(arrivals, time.Now())
		mu.Unlock()
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer srv.Close()
	go func() { time.Sleep(400 * time.Millisecond); close(release) }()
	start := time.Now()
	res, err := Run(context.Background(),
		Target{Name: "slow", URL: srv.URL + "/v1/chat/completions", Dialect: timeline.OpenAIChat, Model: "m"},
		Cell{Prompt: "200", MaxTokens: 256, Arrival: Constant, Rate: 200, Duration: 300 * time.Millisecond, Conns: 128, KeepAlive: true, Timeout: 5 * time.Second},
		Options{})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(arrivals) != 60 || res.Sent != 60 || res.OK != 60 {
		t.Fatalf("arrivals %d sent %d ok %d", len(arrivals), res.Sent, res.OK)
	}
	last := arrivals[len(arrivals)-1].Sub(start)
	if last > 390*time.Millisecond {
		t.Fatalf("last arrival at %v: arrivals waited for responses", last)
	}
	if res.MaxInFlight < 55 {
		t.Fatalf("max in flight %d: the driver coordinated with the server", res.MaxInFlight)
	}
	// Latency is measured from the scheduled time, so the first request
	// (held ~380ms) reports more than the last (held ~100ms).
	if res.Total.Max() < int64(300*time.Millisecond) {
		t.Fatalf("max latency %v", time.Duration(res.Total.Max()))
	}
}

// The acceptance row: a run whose send skew p99 exceeds 1 ms is invalid.
func TestSaturationCheckMarksSkewedRunInvalid(t *testing.T) {
	ok := &Result{Skew: newH(200 * time.Microsecond), Sent: 100, Scheduled: 100}
	ok.judge()
	if !ok.Valid {
		t.Fatalf("200us skew must be valid: %v", ok.Invalid)
	}
	bad := &Result{Skew: newH(3 * time.Millisecond), Sent: 100, Scheduled: 100}
	bad.judge()
	if bad.Valid || len(bad.Invalid) != 1 {
		t.Fatalf("3ms skew must be invalid: %+v", bad)
	}
	closed := &Result{Skew: newH(3 * time.Millisecond), Sent: 100, Scheduled: 100, ClosedLoop: true}
	closed.judge()
	if !closed.Valid {
		t.Fatal("closed loop has no schedule to skew from")
	}
	short := &Result{Skew: newH(0), Sent: 90, Scheduled: 100}
	short.judge()
	if short.Valid {
		t.Fatal("an interrupted run is invalid")
	}
}

func newH(v time.Duration) *histogram {
	h := newHistogram()
	for i := 0; i < 100; i++ {
		h.Record(int64(v))
	}
	return h
}

// A saturated generator is caught end to end: every request goroutine
// starts 3 ms after its scheduled time (as on a CPU-starved driver), so the
// send skew p99 crosses 1 ms and the run is marked invalid.
func TestSaturatedGeneratorRunIsInvalid(t *testing.T) {
	srv := httptest.NewServer(mock.New(mock.Defaults()))
	defer srv.Close()
	res, err := Run(context.Background(),
		Target{Name: "m", URL: srv.URL + "/v1/chat/completions", Dialect: timeline.OpenAIChat, Model: "m"},
		Cell{Prompt: "200", MaxTokens: 256, Arrival: Constant, Rate: 100, Duration: 200 * time.Millisecond, KeepAlive: true},
		Options{sendDelay: 3 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if res.Valid || time.Duration(res.Skew.Percentile(99)) < 3*time.Millisecond {
		t.Fatalf("skew p99 %v should invalidate (valid=%v)", time.Duration(res.Skew.Percentile(99)), res.Valid)
	}
}

func TestRunAgainstMockStreamsAndWritesRaw(t *testing.T) {
	cfg := mock.Defaults()
	cfg.ChunkInterval = time.Millisecond
	cfg.Heartbeats = 2
	srv := httptest.NewServer(mock.New(cfg))
	defer srv.Close()
	raw := filepath.Join(t.TempDir(), "r.jsonl.gz")
	for _, d := range timeline.Dialects() {
		path := map[timeline.Dialect]string{timeline.OpenAIChat: "/v1/chat/completions", timeline.OpenAIResponses: "/v1/responses", timeline.Anthropic: "/v1/messages"}[d]
		res, err := Run(context.Background(),
			Target{Name: "direct", URL: srv.URL + path, Dialect: d, Model: "m", Identities: []Identity{{Key: "k1"}, {Key: "k2"}}},
			Cell{Prompt: "1k", Stream: true, MaxTokens: 256, Arrival: Poisson, Rate: 200, Warmup: 50 * time.Millisecond, Duration: 250 * time.Millisecond, KeepAlive: true, Seed: 3},
			Options{RawPath: raw})
		if err != nil {
			t.Fatal(err)
		}
		if res.OK != res.Sent || res.Sent != res.Scheduled || res.OK == 0 {
			t.Fatalf("%s: ok %d sent %d sched %d errors %v", d, res.OK, res.Sent, res.Scheduled, res.Errors)
		}
		if res.TTFT.Percentile(50) <= res.TTFB.Percentile(50)-1 || res.Total.Percentile(50) < int64(19*time.Millisecond) {
			t.Fatalf("%s: ttfb %d ttft %d total %d", d, res.TTFB.Percentile(50), res.TTFT.Percentile(50), res.Total.Percentile(50))
		}
		if res.PromptTokens != 1010 || len(res.Deviations) == 0 {
			t.Fatalf("%s: prompt tokens %d deviations %v", d, res.PromptTokens, res.Deviations)
		}
	}
	if st, err := os.Stat(raw); err != nil || st.Size() == 0 {
		t.Fatalf("raw file: %v", err)
	}
}

func TestErrorsAreClassified(t *testing.T) {
	cfg := mock.Defaults()
	cfg.Rate429 = 1
	srv := httptest.NewServer(mock.New(cfg))
	res, err := Run(context.Background(),
		Target{Name: "m", URL: srv.URL + "/v1/chat/completions", Dialect: timeline.OpenAIChat, Model: "m"},
		Cell{Prompt: "200", MaxTokens: 256, Arrival: Constant, Rate: 100, Duration: 100 * time.Millisecond, KeepAlive: true},
		Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK != 0 || res.Errors["http_429"] != 10 {
		t.Fatalf("%+v", res.Errors)
	}
	srv.Close()
	res, _ = Run(context.Background(),
		Target{Name: "m", URL: srv.URL + "/v1/chat/completions", Dialect: timeline.OpenAIChat, Model: "m"},
		Cell{Prompt: "200", MaxTokens: 256, Arrival: Constant, Rate: 100, Duration: 50 * time.Millisecond, KeepAlive: true},
		Options{})
	if res.Errors["refused"] != 5 {
		t.Fatalf("closed server: %+v", res.Errors)
	}
}

func TestClosedLoopIsLabelled(t *testing.T) {
	srv := httptest.NewServer(mock.New(mock.Defaults()))
	defer srv.Close()
	res, err := Run(context.Background(),
		Target{Name: "m", URL: srv.URL + "/v1/chat/completions", Dialect: timeline.OpenAIChat, Model: "m"},
		Cell{Prompt: "200", MaxTokens: 256, Concurrency: 4, Duration: 100 * time.Millisecond, KeepAlive: true},
		Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.ClosedLoop || res.OK == 0 || res.MaxInFlight > 4 {
		t.Fatalf("closed loop %+v", res)
	}
}
