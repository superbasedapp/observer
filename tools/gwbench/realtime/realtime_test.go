package realtime

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
)

// fastMock is a mock shaped for tests: first audio after 30 ms, six deltas
// 5 ms apart.
func fastMock(t *testing.T, mut func(*Config)) (*Mock, *httptest.Server) {
	t.Helper()
	cfg := Defaults()
	cfg.FirstAudioDelay, cfg.DeltaInterval, cfg.AudioDeltas, cfg.DeltaBytes = 30*time.Millisecond, 5*time.Millisecond, 6, 64
	cfg.VADSilence = 40 * time.Millisecond
	if mut != nil {
		mut(&cfg)
	}
	m := NewMock(cfg)
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	return m, srv
}

func wsURL(srv *httptest.Server) string {
	return "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/realtime?model=gpt-realtime"
}

// TestDirectRunMeasures: a run direct to the mock measures every turn's
// TTFA (at least the first-audio delay), the added jitter of every audio gap
// before a cancel (near zero, direct), and on each barge-in turn the cancel
// to the last audio and to the mock seeing it.
func TestDirectRunMeasures(t *testing.T) {
	m, srv := fastMock(t, nil)
	cfg := RunDefaults()
	cfg.Turns, cfg.BargeInEvery, cfg.BargeInAfter, cfg.MockURL = 4, 2, 2, srv.URL
	res, err := Run(context.Background(), Target{Name: "direct", URL: wsURL(srv)}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Turns != 4 || res.Failed != 0 {
		t.Fatalf("turns %d, failed %d: %v", res.Turns, res.Failed, res.Errors)
	}
	if res.TTFA.Count() != 4 {
		t.Fatalf("TTFA samples %d, want 4", res.TTFA.Count())
	}
	if p := time.Duration(res.TTFA.Percentile(50)); p < 30*time.Millisecond || p > 2*time.Second {
		t.Fatalf("TTFA p50 %v, want at least the 30 ms first-audio delay", p)
	}
	// Two full turns of 6 deltas (5 gaps each) and two barge-in turns cut
	// after their second delta (1 gap each).
	if n := res.AddedJitter.Count(); n != 12 {
		t.Fatalf("jitter samples %d, want 12", n)
	}
	if p := time.Duration(res.AddedJitter.Percentile(99)); p > time.Second {
		t.Fatalf("direct added jitter p99 %v", p)
	}
	if res.BargeInLastAudio.Count() != 2 || res.BargeInMockSeen.Count() != 2 {
		t.Fatalf("barge-in samples %d / %d, want 2 / 2", res.BargeInLastAudio.Count(), res.BargeInMockSeen.Count())
	}
	if len(m.Cancels()) != 2 {
		t.Fatalf("the mock saw %d cancels", len(m.Cancels()))
	}
	s := Summarize(res)
	if s.Target != "direct" || s.TTFA.N != 4 || s.TTFA.P50 < 30 {
		t.Fatalf("summary %+v", s)
	}
}

// TestServerVADRun: under server VAD the mock answers each turn of audio
// input with a response of its own, and TTFA counts from the last append
// (so it holds the VAD silence and the first-audio delay).
func TestServerVADRun(t *testing.T) {
	_, srv := fastMock(t, func(c *Config) { c.ServerVAD = true })
	cfg := RunDefaults()
	cfg.Turns, cfg.Turn, cfg.Appends, cfg.AppendInterval, cfg.BargeInEvery = 3, TurnVAD, 3, 5*time.Millisecond, 0
	res, err := Run(context.Background(), Target{Name: "direct", URL: wsURL(srv)}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Failed != 0 || res.TTFA.Count() != 3 {
		t.Fatalf("failed %d, TTFA samples %d: %v", res.Failed, res.TTFA.Count(), res.Errors)
	}
	if p := time.Duration(res.TTFA.Percentile(50)); p < 70*time.Millisecond {
		t.Fatalf("VAD TTFA p50 %v, want at least silence + first audio (70 ms)", p)
	}
}

// session is a raw test client.
func dial(t *testing.T, srv *httptest.Server) (*websocket.Conn, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	c, _, err := websocket.Dial(ctx, wsURL(srv), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	return c, ctx
}

func read(t *testing.T, ctx context.Context, c *websocket.Conn) map[string]any {
	t.Helper()
	_, msg, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ev map[string]any
	if err := json.Unmarshal(msg, &ev); err != nil {
		t.Fatal(err)
	}
	return ev
}

func send(t *testing.T, ctx context.Context, c *websocket.Conn, ev string) {
	t.Helper()
	if err := c.Write(ctx, websocket.MessageText, []byte(ev)); err != nil {
		t.Fatal(err)
	}
}

// readUntil reads events up to and including one of type typ, returning
// them all.
func readUntil(t *testing.T, ctx context.Context, c *websocket.Conn, typ string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for {
		ev := read(t, ctx, c)
		out = append(out, ev)
		if ev["type"] == typ {
			return out
		}
	}
}

// TestMockResponseAndUsage: a response is the GA event sequence, each audio
// delta carries the mock's send time, and response.done reports the
// configured usage.
func TestMockResponseAndUsage(t *testing.T) {
	_, srv := fastMock(t, nil)
	c, ctx := dial(t, srv)
	if ev := read(t, ctx, c); ev["type"] != "session.created" {
		t.Fatalf("first event %v", ev)
	}
	send(t, ctx, c, `{"type":"response.create"}`)
	evs := readUntil(t, ctx, c, "response.done")
	var types []string
	audio := 0
	for _, ev := range evs {
		types = append(types, ev["type"].(string))
		if ev["type"] == "response.output_audio.delta" {
			audio++
			if sent, _ := ev[SentAtField].(float64); sent <= 0 {
				t.Fatalf("audio delta without its send time: %v", ev)
			}
		}
	}
	if audio != 6 || types[0] != "response.created" {
		t.Fatalf("events %v", types)
	}
	done := evs[len(evs)-1]["response"].(map[string]any)
	usage := done["usage"].(map[string]any)
	if done["status"] != "completed" || usage["output_tokens"].(float64) != 230 || usage["input_tokens"].(float64) != 520 {
		t.Fatalf("response.done %v", done)
	}
}

// TestMockCancel: a response.cancel stops the audio at once, the response
// ends cancelled, the mock records when it read the cancel, and a cancel
// with nothing in flight is an error event.
func TestMockCancel(t *testing.T) {
	m, srv := fastMock(t, func(c *Config) { c.AudioDeltas, c.DeltaInterval = 50, 20*time.Millisecond })
	c, ctx := dial(t, srv)
	read(t, ctx, c)
	send(t, ctx, c, `{"type":"response.create"}`)
	var id string
	for {
		ev := read(t, ctx, c)
		if ev["type"] == "response.created" {
			id = ev["response"].(map[string]any)["id"].(string)
		}
		if ev["type"] == "response.output_audio.delta" {
			break
		}
	}
	before := time.Now().UnixNano()
	send(t, ctx, c, `{"type":"response.cancel"}`)
	evs := readUntil(t, ctx, c, "response.done")
	after := 0
	for _, ev := range evs {
		if ev["type"] == "response.output_audio.delta" {
			after++
		}
	}
	if after > 1 {
		t.Fatalf("%d audio deltas after the cancel", after)
	}
	done := evs[len(evs)-1]["response"].(map[string]any)
	if done["status"] != "cancelled" || done["status_details"].(map[string]any)["reason"] != "client_cancelled" {
		t.Fatalf("response.done %v", done)
	}
	if at := m.Cancels()[id]; at < before {
		t.Fatalf("cancel recorded at %d, sent at %d", at, before)
	}
	send(t, ctx, c, `{"type":"response.cancel"}`)
	if ev := read(t, ctx, c); ev["type"] != "error" {
		t.Fatalf("a cancel with nothing in flight: %v", ev)
	}
	// The read-back route.
	resp, err := http.Get(srv.URL + CancelsPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var got map[string]int64
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil || got[id] == 0 {
		t.Fatalf("cancels read-back %v, %v", got, err)
	}
}

// TestMockOneResponseAtATime: a response.create while one is in flight is
// an error event, as the API answers it.
func TestMockOneResponseAtATime(t *testing.T) {
	_, srv := fastMock(t, func(c *Config) { c.FirstAudioDelay = 200 * time.Millisecond })
	c, ctx := dial(t, srv)
	read(t, ctx, c)
	send(t, ctx, c, `{"type":"response.create"}`)
	send(t, ctx, c, `{"type":"response.create"}`)
	evs := readUntil(t, ctx, c, "error")
	if code := evs[len(evs)-1]["error"].(map[string]any)["code"]; code != "conversation_already_has_active_response" {
		t.Fatalf("error code %v", code)
	}
}

// TestMockJitterIsSubtracted: with jitter on the mock, the gaps it sends
// vary, but a direct run's added jitter stays near zero because each gap is
// measured against the mock's own send gap.
func TestMockJitterIsSubtracted(t *testing.T) {
	_, srv := fastMock(t, func(c *Config) {
		c.Jitter, c.DeltaInterval, c.AudioDeltas = 8*time.Millisecond, 10*time.Millisecond, 10
	})
	cfg := RunDefaults()
	cfg.Turns, cfg.BargeInEvery = 2, 0
	res, err := Run(context.Background(), Target{Name: "direct", URL: wsURL(srv)}, cfg)
	if err != nil || res.Failed != 0 {
		t.Fatalf("%v %v", err, res.Errors)
	}
	if n := res.AddedJitter.Count(); n != 18 {
		t.Fatalf("jitter samples %d, want 18", n)
	}
	if p50 := time.Duration(res.AddedJitter.Percentile(50)); p50 > 5*time.Millisecond {
		t.Fatalf("direct added jitter p50 %v: the mock's own jitter leaked into the measure", p50)
	}
}

// TestRunRefusedHandshake: a path that refuses the upgrade (a gateway with
// realtime off answers 404) fails the run with its status.
func TestRunRefusedHandshake(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"realtime_disabled"}`, http.StatusNotFound)
	}))
	defer srv.Close()
	_, err := Run(context.Background(), Target{Name: "gw", URL: wsURL(srv)}, RunDefaults())
	if err == nil || !strings.Contains(err.Error(), "handshake 404") {
		t.Fatalf("err %v", err)
	}
}

// TestCompare: the added figures are the path's percentiles minus the
// baseline's.
func TestCompare(t *testing.T) {
	h := func(ms ...int64) *stats.Histogram {
		x := stats.NewHistogram()
		for _, v := range ms {
			x.Record(v * 1e6)
		}
		return x
	}
	base := Summarize(Result{Target: Target{Name: "direct"}, TTFA: h(100, 100, 100), AddedJitter: h(1, 1)})
	gw := Summarize(Result{Target: Target{Name: "gateway"}, TTFA: h(130, 130, 130), AddedJitter: h(3, 3)})
	a := Compare(gw, base)
	if a.Target != "gateway" || a.Baseline != "direct" {
		t.Fatalf("%+v", a)
	}
	if d := a.TTFA.P50; d < 29.9 || d > 30.1 {
		t.Fatalf("added TTFA p50 %.3f, want 30", d)
	}
	if d := a.Jitter.P99; d < 1.9 || d > 2.1 {
		t.Fatalf("added jitter p99 %.3f, want 2", d)
	}
	if empty := Summarize(Result{}); empty.TTFA.N != 0 || empty.TTFA.P50 != 0 {
		t.Fatalf("empty summary %+v", empty)
	}
}
