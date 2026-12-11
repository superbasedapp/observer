package proxy

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeOutputGuard is a scripted OutputGuard: in pass mode it releases every
// chunk; in any other mode it holds everything and releases it whole at
// Close, unless it blocks.
type fakeOutputGuard struct {
	mu   sync.Mutex
	mode OutputGuardMode
	// blockAtClose aborts at Close; blockOn aborts the Write whose chunk
	// holds it ("" = never).
	blockAtClose bool
	blockOn      string
	held         []byte
	writes       int
	closed       bool
	abortedClose bool
}

func (g *fakeOutputGuard) Mode() OutputGuardMode { return g.mode }

func (g *fakeOutputGuard) Write(_ context.Context, chunk []byte) ([]byte, OutputGuardVerdict, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.writes++
	if g.blockOn != "" && strings.Contains(string(chunk), g.blockOn) {
		return nil, OutputGuardVerdict{Action: OutputGuardActionAbort, Criterion: "secrets"}, nil
	}
	if g.mode == OutputGuardPass {
		return chunk, OutputGuardVerdict{Action: OutputGuardActionPass}, nil
	}
	g.held = append(g.held, chunk...)
	return nil, OutputGuardVerdict{Action: OutputGuardActionHold}, nil
}

func (g *fakeOutputGuard) Close(ctx context.Context) ([]byte, OutputGuardVerdict, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	if ctx.Err() != nil {
		g.abortedClose = true
		return nil, OutputGuardVerdict{Action: OutputGuardActionAbort, Criterion: "stream_aborted"}, nil
	}
	if g.blockAtClose {
		return nil, OutputGuardVerdict{Action: OutputGuardActionAbort, Criterion: "pii"}, nil
	}
	out := g.held
	g.held = nil
	return out, OutputGuardVerdict{Action: OutputGuardActionPass}, nil
}

// fakeOutputFactory hands out one guard and records the metadata it saw.
type fakeOutputFactory struct {
	mu    sync.Mutex
	guard *fakeOutputGuard
	err   error
	metas []OutputGuardMeta
}

func (f *fakeOutputFactory) open(_ context.Context, meta OutputGuardMeta) (OutputGuard, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.metas = append(f.metas, meta)
	if f.err != nil {
		return nil, f.err
	}
	if f.guard == nil {
		return nil, nil
	}
	return f.guard, nil
}

func (f *fakeOutputFactory) seen() []OutputGuardMeta {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]OutputGuardMeta(nil), f.metas...)
}

// laneSSE is an Anthropic stream whose usage is 10 in, 5 out; its text is
// the content a guard would check.
const laneSSE = "event: message_start\n" +
	`data: {"type":"message_start","message":{"id":"msg_s","model":"claude-haiku-5-5","usage":{"input_tokens":10,"output_tokens":1}}}` + "\n\n" +
	"event: content_block_delta\n" +
	`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"the card is 4111 1111 1111 1111"}}` + "\n\n" +
	"event: message_delta\n" +
	`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}` + "\n\n" +
	"event: message_stop\n" +
	`data: {"type":"message_stop"}` + "\n\n"

// anthropicSSE writes laneSSE in three flushed chunks.
func anthropicSSE(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	fl, _ := w.(http.Flusher)
	for _, part := range strings.SplitAfter(laneSSE, "\n\n") {
		if part == "" {
			continue
		}
		_, _ = w.Write([]byte(part))
		if fl != nil {
			fl.Flush()
		}
	}
}

// slowSSE writes laneSSE event by event with a pause, so each event reaches
// the proxy as its own read.
func slowSSE(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	fl, _ := w.(http.Flusher)
	for _, part := range strings.SplitAfter(laneSSE, "\n\n") {
		if part == "" {
			continue
		}
		_, _ = w.Write([]byte(part))
		if fl != nil {
			fl.Flush()
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestUpLaneOutputGuard pins scope 11 of lane W2-GUARD-WIRE: the node app
// lane runs the output guard through the AppLaneOptions.OutputGuards seam
// with the org gateway's rules. A hold-mode guard that blocks at Close
// releases nothing and answers 403 output_blocked, while the recorded usage
// and the lane hold equal what the upstream reported (C8); a passing guard
// releases what the upstream sent; a nil seam, a factory that answers no
// guard, the default lane and a non-2xx answer are unchanged.
func TestUpLaneOutputGuard(t *testing.T) {
	type tc struct {
		name     string
		upstream http.HandlerFunc
		path     string
		factory  *fakeOutputFactory // nil: no seam
		// want
		status     int
		bodyHas    string
		bodyHasNot string
		bodyExact  string
		turnTokens [2]int64 // input, output; zero: no turn expected
		close      AppLaneOutcome
		factoryHit bool
		check      func(t *testing.T, resp *http.Response, f *fakeOutputFactory)
	}
	upJSON := anthropicOK
	cases := []tc{
		{
			name: "nil seam stream unchanged", upstream: anthropicSSE, path: "/up/hostedapp/v1/messages",
			status: 200, bodyExact: laneSSE, turnTokens: [2]int64{10, 5}, close: AppLaneSettle,
		},
		{
			name: "nil seam json unchanged", upstream: upJSON, path: "/up/hostedapp/v1/messages",
			status: 200, bodyExact: laneAnthropicOK, turnTokens: [2]int64{10, 5}, close: AppLaneSettle,
		},
		{
			name: "factory answers no guard", upstream: anthropicSSE, path: "/up/hostedapp/v1/messages",
			factory: &fakeOutputFactory{}, status: 200, bodyExact: laneSSE, turnTokens: [2]int64{10, 5}, close: AppLaneSettle, factoryHit: true,
		},
		{
			name: "pass mode releases as today", upstream: anthropicSSE, path: "/up/hostedapp/v1/messages",
			factory: &fakeOutputFactory{guard: &fakeOutputGuard{mode: OutputGuardPass}},
			status:  200, bodyExact: laneSSE, turnTokens: [2]int64{10, 5}, close: AppLaneSettle, factoryHit: true,
		},
		{
			name: "hold mode blocked at close stream is 403 and books upstream usage", upstream: anthropicSSE, path: "/up/hostedapp/v1/messages",
			factory: &fakeOutputFactory{guard: &fakeOutputGuard{mode: OutputGuardPartComplete, blockAtClose: true}},
			status:  403, bodyHas: "output_blocked", bodyHasNot: "4111", turnTokens: [2]int64{10, 5}, close: AppLaneSettle, factoryHit: true,
		},
		{
			name: "hold mode passing at close releases the stream", upstream: anthropicSSE, path: "/up/hostedapp/v1/messages",
			factory: &fakeOutputFactory{guard: &fakeOutputGuard{mode: OutputGuardBufferAll}},
			status:  200, bodyExact: laneSSE, turnTokens: [2]int64{10, 5}, close: AppLaneSettle, factoryHit: true,
		},
		{
			name: "buffer_all json blocked is 403 and books upstream usage", upstream: upJSON, path: "/up/hostedapp/v1/messages",
			factory: &fakeOutputFactory{guard: &fakeOutputGuard{mode: OutputGuardBufferAll, blockAtClose: true}},
			status:  403, bodyHas: "output_blocked", bodyHasNot: "msg_provider", turnTokens: [2]int64{10, 5}, close: AppLaneSettle, factoryHit: true,
		},
		{
			name: "buffer_all json passing gets the released length", upstream: upJSON, path: "/up/hostedapp/v1/messages",
			factory: &fakeOutputFactory{guard: &fakeOutputGuard{mode: OutputGuardBufferAll}},
			status:  200, bodyExact: laneAnthropicOK, turnTokens: [2]int64{10, 5}, close: AppLaneSettle, factoryHit: true,
			check: func(t *testing.T, resp *http.Response, _ *fakeOutputFactory) {
				if resp.Header.Get("Content-Length") != strconv.Itoa(len(laneAnthropicOK)) {
					t.Errorf("Content-Length = %q, want the released body's %d", resp.Header.Get("Content-Length"), len(laneAnthropicOK))
				}
			},
		},
		{
			name: "factory error fails closed and still books usage", upstream: anthropicSSE, path: "/up/hostedapp/v1/messages",
			factory: &fakeOutputFactory{err: errors.New("policy unreadable")},
			status:  403, bodyHas: "output_blocked", bodyHasNot: "4111", turnTokens: [2]int64{10, 5}, close: AppLaneSettle, factoryHit: true,
		},
		{
			name: "abort after a release ends the stream", upstream: slowSSE, path: "/up/hostedapp/v1/messages",
			factory: &fakeOutputFactory{guard: &fakeOutputGuard{mode: OutputGuardPass, blockOn: "4111"}},
			status:  200, bodyHas: "message_start", bodyHasNot: "4111", close: AppLaneUnknown, factoryHit: true,
		},
		{
			name: "encoded body in a hold mode is refused", upstream: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Encoding", "br")
				_, _ = w.Write([]byte(laneAnthropicOK))
			}, path: "/up/hostedapp/v1/messages",
			factory: &fakeOutputFactory{guard: &fakeOutputGuard{mode: OutputGuardPartComplete}},
			status:  403, bodyHas: appLaneCodeEncoded, bodyHasNot: "msg_provider", factoryHit: true, close: AppLaneSettle, turnTokens: [2]int64{10, 5},
			check: func(t *testing.T, _ *http.Response, f *fakeOutputFactory) {
				if !f.guard.abortedClose {
					t.Error("the guard of a refused encoded body was not closed with an aborted context")
				}
			},
		},
		// W2M-65 F5: no guard reads an encoded body in any mode, pass
		// included, so a pass-mode guard refuses it too (never relayed
		// unchecked under a guard).
		{
			name: "encoded body in pass mode is refused", upstream: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Content-Encoding", "gzip")
				_, _ = w.Write([]byte(laneSSE))
			}, path: "/up/hostedapp/v1/messages",
			factory: &fakeOutputFactory{guard: &fakeOutputGuard{mode: OutputGuardPass}},
			status:  403, bodyHas: appLaneCodeEncoded, bodyHasNot: "4111", factoryHit: true,
			check: func(t *testing.T, resp *http.Response, f *fakeOutputFactory) {
				if !f.guard.abortedClose || f.guard.writes != 0 {
					t.Errorf("guard writes=%d abortedClose=%v, want none and an aborted close", f.guard.writes, f.guard.abortedClose)
				}
				if resp.Header.Get("Content-Encoding") != "" {
					t.Errorf("the refusal carries the upstream's Content-Encoding %q", resp.Header.Get("Content-Encoding"))
				}
			},
		},
		{
			name: "default lane never opens a guard", upstream: anthropicSSE, path: "/v1/messages",
			factory: &fakeOutputFactory{guard: &fakeOutputGuard{mode: OutputGuardBufferAll, blockAtClose: true}},
			status:  200, bodyExact: laneSSE, turnTokens: [2]int64{10, 5},
		},
		{
			name: "non-2xx answer is never guarded", upstream: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}`))
			}, path: "/up/hostedapp/v1/messages",
			factory: &fakeOutputFactory{guard: &fakeOutputGuard{mode: OutputGuardBufferAll, blockAtClose: true}},
			status:  429, bodyHas: "rate_limit_error", close: AppLaneRelease,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gate := &fakeAppLaneGate{}
			h := newLaneHarness(t, c.upstream, func(o *Options) {
				o.AppLanes.Gate = gate
				if c.factory != nil {
					o.AppLanes.OutputGuards = c.factory.open
				}
			})
			defer h.close()
			resp, body := h.post(t, c.path, laneBody, map[string]string{"X-Superbased-Service": "bot"})
			if resp.StatusCode != c.status {
				t.Fatalf("status = %d, want %d (body %s)", resp.StatusCode, c.status, body)
			}
			if c.bodyExact != "" && string(body) != c.bodyExact {
				t.Fatalf("body = %q, want %q", body, c.bodyExact)
			}
			if c.bodyHas != "" && !strings.Contains(string(body), c.bodyHas) {
				t.Fatalf("body %q lacks %q", body, c.bodyHas)
			}
			if c.bodyHasNot != "" && strings.Contains(string(body), c.bodyHasNot) {
				t.Fatalf("body %q leaked %q", body, c.bodyHasNot)
			}
			if c.factory != nil {
				if got := len(c.factory.seen()) > 0; got != c.factoryHit {
					t.Fatalf("factory called = %v, want %v", got, c.factoryHit)
				}
				if c.factoryHit {
					m := c.factory.seen()[0]
					if m.Lane != "hostedapp" || m.Service != "bot" || m.Model != "claude-haiku-5-5" || m.StatusCode != 200 || m.RequestID == "" {
						t.Fatalf("meta = %+v", m)
					}
				}
			}
			if c.turnTokens != [2]int64{} {
				turns := h.sink.all()
				if len(turns) != 1 || turns[0].InputTokens != c.turnTokens[0] || turns[0].OutputTokens != c.turnTokens[1] {
					t.Fatalf("turns = %+v, want one with %v tokens (the upstream's usage)", turns, c.turnTokens)
				}
			}
			if c.close != "" {
				_, closes := gate.snapshot()
				if len(closes) != 1 || closes[0].Outcome != c.close {
					t.Fatalf("lane closes = %+v, want one %s", closes, c.close)
				}
				if c.close == AppLaneSettle && closes[0].Tokens != c.turnTokens[0]+c.turnTokens[1] {
					t.Fatalf("settled %d tokens, want the upstream's %d", closes[0].Tokens, c.turnTokens[0]+c.turnTokens[1])
				}
			}
			if c.check != nil {
				c.check(t, resp, c.factory)
			}
		})
	}
}

// TestUpLaneOutputGuardCutBeforeRelease pins the cut rule: a holding guard
// whose upstream read fails before anything was released answers 502, never
// an empty 200, and drops what it held.
func TestUpLaneOutputGuardCutBeforeRelease(t *testing.T) {
	g := &fakeOutputGuard{mode: OutputGuardPartComplete}
	f := &fakeOutputFactory{guard: g}
	h := newLaneHarness(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "500")
		_, _ = w.Write([]byte(`{"id":"msg_cut"`)) // short body: the read fails
	}, func(o *Options) { o.AppLanes.OutputGuards = f.open })
	defer h.close()
	resp, body := h.post(t, "/up/hostedapp/v1/messages", laneBody, nil)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), appLaneCodeUpstreamUnavailable) {
		t.Fatalf("got %d %s, want 502 upstream_unavailable", resp.StatusCode, body)
	}
	if !g.abortedClose || strings.Contains(string(body), "msg_cut") {
		t.Fatalf("held bytes released or the guard not closed aborted: %s", body)
	}
}

// TestUpLaneOutputGuardStreamErrorEvent (E2E-14): a block after part of an
// event stream was released ends it with the wire's own error event carrying
// output_blocked (internal/streamend, the org gateway's table), named by the
// request path, after whole events only: never a stream that simply ends,
// never half an event, never the blocked text.
func TestUpLaneOutputGuardStreamErrorEvent(t *testing.T) {
	const marker = "4111 1111"
	rows := []struct {
		name   string
		path   string
		events []string
		// isError checks the last event (name, data).
		isError func(name, data string) bool
	}{
		{
			"anthropic messages", "/up/hostedapp/v1/messages", strings.SplitAfter(laneSSE, "\n\n"),
			func(name, data string) bool {
				return name == "error" && strings.Contains(data, `"details":{"error_code":"output_blocked"}`) && strings.Contains(data, `"type":"permission_error"`)
			},
		},
		{"openai chat completions", "/up/hostedapp/v1/chat/completions", []string{
			`data: {"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"hello "}}]}` + "\n\n",
			`data: {"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"the card is 4111 1111"}}]}` + "\n\n",
			"data: [DONE]\n\n",
		}, func(name, data string) bool {
			return name == "" && strings.HasPrefix(data, `{"error":{`) && strings.Contains(data, `"code":"output_blocked"`)
		}},
		{"openai responses", "/up/hostedapp/v1/responses", []string{
			"event: response.created\n" + `data: {"type":"response.created","response":{"id":"r"}}` + "\n\n",
			"event: response.output_text.delta\n" + `data: {"type":"response.output_text.delta","delta":"the card is 4111 1111"}` + "\n\n",
		}, func(name, data string) bool {
			return name == "error" && strings.Contains(data, `"type":"error"`) && strings.Contains(data, `"code":"output_blocked"`)
		}},
		{"gemini", "/up/hostedapp/v1beta/models/gemini-3-flash:streamGenerateContent", []string{
			`data: {"candidates":[{"content":{"parts":[{"text":"hello "}],"role":"model"}}]}` + "\n\n",
			`data: {"candidates":[{"content":{"parts":[{"text":"the card is 4111 1111"}],"role":"model"}}]}` + "\n\n",
		}, func(name, data string) bool {
			return name == "" && strings.Contains(data, `"status":"PERMISSION_DENIED"`) && strings.Contains(data, `"reason":"output_blocked"`)
		}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			// The first event arrives split across two reads, so pass mode's
			// release of it must wait for its end.
			upstream := func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				fl, _ := w.(http.Flusher)
				first := r.events[0]
				reads := []string{first[:len(first)/2], first[len(first)/2:]}
				reads = append(reads, r.events[1:]...)
				for _, part := range reads {
					if part == "" {
						continue
					}
					_, _ = w.Write([]byte(part))
					if fl != nil {
						fl.Flush()
					}
					time.Sleep(20 * time.Millisecond)
				}
			}
			f := &fakeOutputFactory{guard: &fakeOutputGuard{mode: OutputGuardPass, blockOn: marker}}
			h := newLaneHarness(t, upstream, func(o *Options) {
				o.AppLanes.Gate = &fakeAppLaneGate{}
				o.AppLanes.OutputGuards = f.open
			})
			defer h.close()
			resp, body := h.post(t, r.path, laneBody, map[string]string{"X-Superbased-Service": "bot"})
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d body %s", resp.StatusCode, body)
			}
			got := string(body)
			if strings.Contains(got, marker) {
				t.Fatalf("released the blocked text: %q", got)
			}
			if !strings.HasPrefix(got, r.events[0]) {
				t.Fatalf("the first whole event was not released: %q", got)
			}
			rest := got[len(r.events[0]):]
			if strings.Count(rest, "\n\n") != 1 || !strings.HasSuffix(rest, "\n\n") {
				t.Fatalf("after the first event, want exactly one more event (the error): %q", rest)
			}
			var name, data string
			for _, line := range strings.Split(strings.TrimSpace(rest), "\n") {
				switch {
				case strings.HasPrefix(line, "event: "):
					name = strings.TrimPrefix(line, "event: ")
				case strings.HasPrefix(line, "data: "):
					data = strings.TrimPrefix(line, "data: ")
				}
			}
			if !r.isError(name, data) {
				t.Fatalf("the stream does not end with the wire's error event: event %q data %s", name, data)
			}
		})
	}
}

// TestLaneStreamWire pins the lane's wire: by path, else by the lane's
// provider; a response that is not a known stream has none.
func TestLaneStreamWire(t *testing.T) {
	cases := []struct {
		meta OutputGuardMeta
		want string
	}{
		{OutputGuardMeta{Endpoint: "/up/a/v1/messages"}, "anthropic_messages"},
		{OutputGuardMeta{Endpoint: "/up/a/v1/responses", Provider: "anthropic"}, "openai_responses"},
		{OutputGuardMeta{Endpoint: "/up/a/v1/completions"}, "openai_chat_completions"},
		{OutputGuardMeta{Endpoint: "/up/a/custom", Provider: "openai"}, "openai_chat_completions"},
		{OutputGuardMeta{Endpoint: "/up/a/custom", Provider: "google"}, "gemini_generate_content"},
		{OutputGuardMeta{Endpoint: "/up/a/custom"}, ""},
	}
	for _, c := range cases {
		if got := string(laneStreamWire(c.meta)); got != c.want {
			t.Errorf("%+v: %q, want %q", c.meta, got, c.want)
		}
	}
}
