package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/models"
)

// splitReader yields data in fixed-size chunks across several Read calls,
// so a test sees a stream that arrives in more than one piece.
type splitReader struct {
	data  []byte
	off   int
	chunk int
}

func (r *splitReader) Read(b []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := min(len(r.data)-r.off, r.chunk, len(b))
	copy(b, r.data[r.off:r.off+n])
	r.off += n
	return n, nil
}

// tickClock returns a clock that advances 10ms on every call, so a stamp
// taken on a later read is distinguishable from the first read's.
func tickClock(base time.Time) func() time.Time {
	var mu sync.Mutex
	tick := 0
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		tick++
		return base.Add(time.Duration(tick) * 10 * time.Millisecond)
	}
}

const ttftSSE = "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
	"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"

// TestTeeStreamFirstChunkTime pins PLN-7's capture seam on both relays:
// the stamp is the first read's (later reads never re-stamp it), the body
// is still forwarded and captured whole, and a stream that delivers no
// byte returns a zero stamp, so "no observation" is never confused with
// a real 0ms.
func TestTeeStreamFirstChunkTime(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name      string
		body      string
		guarded   bool
		wantFirst time.Time
	}{
		{name: "teeStream multi-chunk", body: ttftSSE, wantFirst: base.Add(10 * time.Millisecond)},
		{name: "unguarded relay multi-chunk", body: ttftSSE, guarded: true, wantFirst: base.Add(10 * time.Millisecond)},
		{name: "teeStream empty stream", body: ""},
		{name: "unguarded relay empty stream", body: "", guarded: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := &Proxy{now: tickClock(base)}
			rd := &splitReader{data: []byte(c.body), chunk: max(len(c.body)/4, 1)}
			rec := httptest.NewRecorder()
			var captured []byte
			var first time.Time
			if c.guarded {
				var done bool
				captured, done, first = p.teeStreamGuarded(context.Background(), rec, rd, nil)
				if !done {
					t.Error("upstreamDone = false for a stream read to its end")
				}
			} else {
				captured, first = p.teeStream(context.Background(), rec, rd)
			}
			if string(captured) != c.body {
				t.Errorf("captured = %q, want %q", captured, c.body)
			}
			if rec.Body.String() != c.body {
				t.Errorf("forwarded = %q, want %q", rec.Body.String(), c.body)
			}
			if !first.Equal(c.wantFirst) {
				t.Errorf("firstChunkAt = %v, want %v", first, c.wantFirst)
			}
		})
	}
}

// TestBuildStreamTurnTTFT pins the conversion from the first-chunk stamp to
// APITurn.TimeToFirstTokenMS, and that a zero stamp (a buffered body, the
// sniffed-SSE fallback) leaves the column unset rather than faking a value.
func TestBuildStreamTurnTTFT(t *testing.T) {
	t.Parallel()
	start := time.Unix(0, 0)
	p := &Proxy{now: func() time.Time { return start.Add(900 * time.Millisecond) }}
	req := requestShape{Model: "claude-sonnet-4"}
	cases := []struct {
		name  string
		first time.Time
		want  int64
	}{
		{name: "streamed", first: start.Add(500 * time.Millisecond), want: 500},
		{name: "buffered", first: time.Time{}, want: 0},
	}
	for _, c := range cases {
		turn := p.buildStreamTurn(models.ProviderAnthropic, req, []byte(ttftSSE), http.Header{}, start, c.first, "")
		if turn.TimeToFirstTokenMS != c.want {
			t.Errorf("%s: TimeToFirstTokenMS = %d, want %d", c.name, turn.TimeToFirstTokenMS, c.want)
		}
		if turn.TotalResponseMS != 900 {
			t.Errorf("%s: TotalResponseMS = %d, want 900", c.name, turn.TotalResponseMS)
		}
	}
}

// TestStreamedTurnRecordsTimeToFirstByte runs a real streamed exchange
// through the proxy, on the default lane (teeStream) and on an app lane
// with a pass-mode output guard (the guarded relay), against an upstream
// that waits before its first byte. The recorded turn carries a time to
// first byte that covers the wait and is no larger than the whole
// response.
func TestStreamedTurnRecordsTimeToFirstByte(t *testing.T) {
	const wait = 60 * time.Millisecond
	delayed := func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(wait)
		anthropicSSE(w, r)
	}
	cases := []struct {
		name    string
		path    string
		factory *fakeOutputFactory
	}{
		{name: "default lane", path: "/v1/messages"},
		{name: "guarded app lane", path: "/up/hostedapp/v1/messages", factory: &fakeOutputFactory{guard: &fakeOutputGuard{mode: OutputGuardPass}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newLaneHarness(t, delayed, func(o *Options) {
				if c.factory != nil {
					o.AppLanes.Gate = &fakeAppLaneGate{}
					o.AppLanes.OutputGuards = c.factory.open
				}
			})
			defer h.close()
			resp, body := h.post(t, c.path, laneBody, map[string]string{"X-Superbased-Service": "bot"})
			if resp.StatusCode != http.StatusOK || string(body) != laneSSE {
				t.Fatalf("status %d body %q", resp.StatusCode, body)
			}
			turns := h.sink.all()
			if len(turns) != 1 {
				t.Fatalf("turns = %d, want 1", len(turns))
			}
			tr := turns[0]
			if tr.TimeToFirstTokenMS < wait.Milliseconds() || tr.TimeToFirstTokenMS > tr.TotalResponseMS {
				t.Fatalf("TimeToFirstTokenMS = %d, want >= %d and <= TotalResponseMS %d", tr.TimeToFirstTokenMS, wait.Milliseconds(), tr.TotalResponseMS)
			}
			if !strings.Contains(string(body), "message_stop") {
				t.Fatal("stream not relayed to its end")
			}
		})
	}
}
