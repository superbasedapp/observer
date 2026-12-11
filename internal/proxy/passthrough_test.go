package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/zenpass"
)

// zenEcho is a stand-in destination: it echoes what it reads, upper-cased.
func zenEcho(t *testing.T) (addr string, dials *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 64)
				n, _ := c.Read(b)
				_, _ = c.Write([]byte(strings.ToUpper(string(b[:n]))))
			}()
		}
	}()
	dials = &atomic.Int64{}
	return ln.Addr().String(), dials
}

// zenProxy builds a proxy whose pass-through dials the echo server.
func zenProxy(t *testing.T, on bool, token string, required bool) (*httptest.Server, *fakeSink, *atomic.Int64, *[]string) {
	t.Helper()
	echo, dials := zenEcho(t)
	var (
		mu      sync.Mutex
		targets []string
	)
	sink := &fakeSink{}
	p, err := New(Options{
		AnthropicUpstream: "http://127.0.0.1:1",
		OpenAIUpstream:    "http://127.0.0.1:1",
		ChatGPTUpstream:   "http://127.0.0.1:1",
		Sink:              sink,
		ClientToken:       token,
		RequireClientAuth: required,
		ZenPassThrough:    on,
		ZenPassThroughDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			mu.Lock()
			targets = append(targets, addr)
			mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, network, echo)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(p.Handler())
	t.Cleanup(ts.Close)
	return ts, sink, dials, &targets
}

// connect sends one CONNECT and, on 200, a payload; it returns the status
// and what came back through the tunnel.
func connect(t *testing.T, proxyURL, target string, hdr map[string]string, payload string) (int, string) {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(proxyURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	for k, v := range hdr {
		req += k + ": " + v + "\r\n"
	}
	if _, err := io.WriteString(c, req+"\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, ""
	}
	if _, err := io.WriteString(c, payload); err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(br)
	return resp.StatusCode, string(b)
}

func basic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// waitTurns waits for the detached insert of a closed tunnel.
func waitTurns(sink *fakeSink, n int) {
	for i := 0; i < 100 && len(sink.all()) < n; i++ {
		time.Sleep(10 * time.Millisecond)
	}
}

// TestZenPassThroughRecordsFreeCall: a tunnel to the Zen API host is passed
// through unopened and recorded as a free Zen call with the launch's model.
func TestZenPassThroughRecordsFreeCall(t *testing.T) {
	ts, sink, _, targets := zenProxy(t, true, "", false)
	code, got := connect(t, ts.URL, "opencode.ai:443", map[string]string{"Proxy-Authorization": basic("big-pickle", "")}, "hello")
	if code != http.StatusOK || got != "HELLO" {
		t.Fatalf("CONNECT = %d %q, want 200 HELLO", code, got)
	}
	if len(*targets) != 1 || (*targets)[0] != "opencode.ai:443" {
		t.Fatalf("dialled %v", *targets)
	}
	waitTurns(sink, 1)
	turns := sink.all()
	if len(turns) != 1 {
		t.Fatalf("turns = %+v, want one", turns)
	}
	tr := turns[0]
	if tr.Provider != zenpass.Provider || tr.Model != "big-pickle" || tr.CostUSD != 0 || tr.InputTokens != 0 ||
		tr.StopReason != zenpass.StopReason || !strings.HasPrefix(tr.RequestID, "zenpass-") {
		t.Fatalf("turn = %+v", tr)
	}
}

// TestZenPassThroughCatalogueNotRecorded: the catalogue host is tunnelled
// but is not a call.
func TestZenPassThroughCatalogueNotRecorded(t *testing.T) {
	ts, sink, _, _ := zenProxy(t, true, "", false)
	if code, got := connect(t, ts.URL, "models.opencode.ai:443", nil, "x"); code != 200 || got != "X" {
		t.Fatalf("CONNECT = %d %q", code, got)
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(sink.all()); n != 0 {
		t.Fatalf("recorded %d turns for the catalogue host", n)
	}
}

// TestZenPassThroughRefusals: every gate refuses before any dial.
func TestZenPassThroughRefusals(t *testing.T) {
	for _, tc := range []struct {
		name     string
		on       bool
		token    string
		required bool
		target   string
		hdr      map[string]string
		want     int
	}{
		{"feature off", false, "", false, "opencode.ai:443", nil, http.StatusMethodNotAllowed},
		{"other host", true, "", false, "api.anthropic.com:443", nil, http.StatusForbidden},
		{"other port", true, "", false, "opencode.ai:80", nil, http.StatusForbidden},
		{"look-alike", true, "", false, "opencode.ai.example.com:443", nil, http.StatusForbidden},
		{"ip literal", true, "", false, "127.0.0.1:443", nil, http.StatusForbidden},
		{"token missing", true, testProxyClientToken, true, "opencode.ai:443", nil, http.StatusProxyAuthRequired},
		{"token wrong", true, testProxyClientToken, true, "opencode.ai:443", map[string]string{"Proxy-Authorization": basic("x", "nope")}, http.StatusProxyAuthRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, sink, dials, _ := zenProxy(t, tc.on, tc.token, tc.required)
			code, _ := connect(t, ts.URL, tc.target, tc.hdr, "")
			if code != tc.want || dials.Load() != 0 || len(sink.all()) != 0 {
				t.Fatalf("status %d dials %d turns %d, want %d 0 0", code, dials.Load(), len(sink.all()), tc.want)
			}
		})
	}
}

// TestZenPassThroughClientToken: with client authentication enforced the
// tunnel opens for the token given as the proxy password.
func TestZenPassThroughClientToken(t *testing.T) {
	ts, _, _, _ := zenProxy(t, true, testProxyClientToken, true)
	if code, got := connect(t, ts.URL, "opencode.ai:443", map[string]string{"Proxy-Authorization": basic("m", testProxyClientToken)}, "ok"); code != 200 || got != "OK" {
		t.Fatalf("CONNECT = %d %q", code, got)
	}
}

// TestZenPassThroughRelayRun: a hosted run's tunnel lands on the run's
// session.
func TestZenPassThroughRelayRun(t *testing.T) {
	ts, sink, _, _ := zenProxy(t, true, "", false)
	if code, _ := connect(t, ts.URL, "opencode.ai:443", map[string]string{sandboxvocab.RelayRunHeader: "run-7"}, "a"); code != 200 {
		t.Fatalf("CONNECT = %d", code)
	}
	waitTurns(sink, 1)
	if turns := sink.all(); len(turns) != 1 || turns[0].SessionID != "rsbx-run-7" || turns[0].Model != zenpass.UnknownModel {
		t.Fatalf("turns = %+v", turns)
	}
}

// TestZenPassDefaultDialRefusesLocal: the default dialer never reaches this
// machine or a private network, whatever the name resolved to.
func TestZenPassDefaultDialRefusesLocal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if c, err := zenPassDefaultDial(context.Background(), "tcp", ln.Addr().String()); err == nil {
		_ = c.Close()
		t.Fatal("dialled a loopback address")
	}
}

// TestZenKeyedLaneCountsPaid: the keyed route (a Zen key configured, so the
// launcher keeps the opencode-zen lane) is read by the proxy like any routed
// request against a fake Zen upstream: the turn carries the model and its
// tokens, the cost is priced (paid), the key reaches the upstream, and no
// CONNECT is involved. No real Zen key was used (owner rule).
func TestZenKeyedLaneCountsPaid(t *testing.T) {
	var gotAuth atomic.Value
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"c1","model":"gpt-5","choices":[{"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
	}))
	defer up.Close()
	sink := &fakeSink{}
	p, err := New(Options{
		AnthropicUpstream: "http://127.0.0.1:1",
		OpenAIUpstream:    "http://127.0.0.1:1",
		ChatGPTUpstream:   "http://127.0.0.1:1",
		AgentUpstreams:    map[string]string{zenpass.Lane: up.URL},
		ZenPassThrough:    true,
		Sink:              sink,
		CostComputer:      &fakeCostComputer{rate: 0.001},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(p.Handler())
	defer ts.Close()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/up/"+zenpass.Lane+"/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer fake-zen-key")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if gotAuth.Load() != "Bearer fake-zen-key" {
		t.Fatalf("upstream saw Authorization %v", gotAuth.Load())
	}
	waitTurns(sink, 1)
	turns := sink.all()
	if len(turns) != 1 {
		t.Fatalf("turns = %+v", turns)
	}
	tr := turns[0]
	if tr.Model != "gpt-5" || tr.InputTokens != 10 || tr.OutputTokens != 5 || tr.CostUSD <= 0 || tr.StopReason == zenpass.StopReason {
		t.Fatalf("keyed turn = %+v, want gpt-5 10/5 tokens and a paid cost", tr)
	}
}
