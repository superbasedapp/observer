package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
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
	"github.com/marmutapp/superbased-observer/internal/tunnelpipe"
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

// drainingGate is fakeGate with the Draining method *quiesce.Gate has, which
// the pass-through reads to wind a tunnel down.
type drainingGate struct{ fakeGate }

func (g *drainingGate) Draining() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.draining
}

// zenHoldProxy builds a pass-through proxy whose destination echoes every
// read until the tunnel closes (a keep-alive connection), with the given
// drain gate and tunnel limits.
func zenHoldProxy(t *testing.T, gate DrainGate, lim tunnelpipe.Limits) (*Proxy, *atomic.Int64) {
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
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	old := zenPassLimits
	zenPassLimits = lim
	t.Cleanup(func() { zenPassLimits = old })
	dials := &atomic.Int64{}
	p, err := New(Options{
		AnthropicUpstream: "http://127.0.0.1:1",
		OpenAIUpstream:    "http://127.0.0.1:1",
		ChatGPTUpstream:   "http://127.0.0.1:1",
		Sink:              &fakeSink{},
		ZenPassThrough:    true,
		DrainGate:         gate,
		ZenPassThroughDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, ln.Addr().String())
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p, dials
}

// openTunnel sends one CONNECT through addr and returns the open tunnel, or
// the refusal.
func openTunnel(t *testing.T, addr string) (net.Conn, *http.Response) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := io.WriteString(c, "CONNECT opencode.ai:443 HTTP/1.1\r\nHost: opencode.ai:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Time{})
	return c, resp
}

// echoOnce writes s through a tunnel and reads it back.
func echoOnce(t *testing.T, c net.Conn, s string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	if _, err := io.WriteString(c, s); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len(s))
	if _, err := io.ReadFull(c, b); err != nil || string(b) != s {
		t.Fatalf("echo %q, %v", b, err)
	}
}

// waitClosed waits for the far end to close c.
func waitClosed(t *testing.T, c net.Conn, within time.Duration) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(within))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("tunnel still open")
	} else if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("tunnel still open after %s", within)
	}
}

// waitFor polls cond for up to 5s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestZenPassThroughDrainRefuses (ZEN-1): while the drain gate is closed a
// CONNECT gets 503 with the drain's Retry-After, as a request does, and
// nothing is dialled.
func TestZenPassThroughDrainRefuses(t *testing.T) {
	gate := &drainingGate{}
	gate.setDraining(true)
	p, dials := zenHoldProxy(t, gate, tunnelpipe.Limits{})
	ts := httptest.NewServer(p.Handler())
	defer ts.Close()
	_, resp := openTunnel(t, strings.TrimPrefix(ts.URL, "http://"))
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "12" || dials.Load() != 0 {
		t.Fatalf("status %d Retry-After %q dials %d, want 503 12 0", resp.StatusCode, resp.Header.Get("Retry-After"), dials.Load())
	}
}

// TestZenPassThroughHoldsDrainSlot (ZEN-1): an open tunnel holds a drain-gate
// slot; when a drain begins, an idle tunnel closes once it has been quiet for
// Limits.Quiet and gives the slot back, so the drain can complete.
func TestZenPassThroughHoldsDrainSlot(t *testing.T) {
	gate := &drainingGate{}
	p, _ := zenHoldProxy(t, gate, tunnelpipe.Limits{Quiet: 100 * time.Millisecond, Tick: 10 * time.Millisecond})
	ts := httptest.NewServer(p.Handler())
	defer ts.Close()
	c, resp := openTunnel(t, strings.TrimPrefix(ts.URL, "http://"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %d", resp.StatusCode)
	}
	echoOnce(t, c, "ping")
	if n := gate.live(); n != 1 {
		t.Fatalf("in flight = %d while a tunnel is open, want 1", n)
	}
	gate.setDraining(true)
	waitClosed(t, c, 5*time.Second)
	waitFor(t, "the slot back", func() bool { return gate.live() == 0 })
}

// TestZenPassThroughIdleTimeout (ZEN-2): an idle tunnel is closed and frees
// its place under the tunnel cap.
func TestZenPassThroughIdleTimeout(t *testing.T) {
	p, _ := zenHoldProxy(t, nil, tunnelpipe.Limits{Idle: 150 * time.Millisecond, Tick: 10 * time.Millisecond})
	ts := httptest.NewServer(p.Handler())
	defer ts.Close()
	c, resp := openTunnel(t, strings.TrimPrefix(ts.URL, "http://"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %d", resp.StatusCode)
	}
	echoOnce(t, c, "x")
	waitClosed(t, c, 5*time.Second)
	waitFor(t, "the tunnel set to empty", func() bool { return p.zenTunnels.count() == 0 })
}

// TestZenPassThroughShutdown (ZEN-1): a stopping proxy refuses new tunnels,
// closes a quiet one within its grace, and Serve returns.
func TestZenPassThroughShutdown(t *testing.T) {
	p, _ := zenHoldProxy(t, nil, tunnelpipe.Limits{Quiet: 50 * time.Millisecond, Tick: 10 * time.Millisecond})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- p.Serve(ctx, ln, ln.Addr().String()) }()
	c, resp := openTunnel(t, ln.Addr().String())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %d", resp.StatusCode)
	}
	echoOnce(t, c, "busy")
	cancel()
	waitClosed(t, c, 5*time.Second)
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return")
	}
	if p.zenTunnels.count() != 0 {
		t.Fatalf("%d tunnels left open", p.zenTunnels.count())
	}
}

// TestZenTunnelSetShutdownClosesTheRest: a tunnel that stays busy past the
// grace is closed when the grace ends.
func TestZenTunnelSetShutdownClosesTheRest(t *testing.T) {
	var s zenTunnelSet
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a2.Close()
	defer b2.Close()
	tun := tunnelpipe.New(a1, b1, tunnelpipe.Limits{Tick: 10 * time.Millisecond, Stop: s.isStopping, Quiet: time.Hour})
	if !s.add(tun) {
		t.Fatal("add refused on a running set")
	}
	go func() { tun.Run(); s.remove(tun) }()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if n := s.shutdown(ctx); n != 1 {
		t.Fatalf("shutdown closed %d, want 1", n)
	}
	if s.add(tunnelpipe.New(a2, b2, tunnelpipe.Limits{})) {
		t.Fatal("add accepted on a stopping set")
	}
}

// TestZenPassThroughOrgRefusal (v1.49.2 ZEN-3): with the switch on, a
// tunnel the organization rules out (ZenPassRefusal answers why) is refused
// with that why before any dial, and the answer is asked per tunnel, so a
// grant that changes while the daemon runs takes effect on the next CONNECT.
func TestZenPassThroughOrgRefusal(t *testing.T) {
	echo, _ := zenEcho(t)
	var (
		why   atomic.Pointer[string]
		dials atomic.Int64
	)
	enforced := "this machine's organization enforces egress"
	why.Store(&enforced)
	sink := &fakeSink{}
	p, err := New(Options{
		AnthropicUpstream: "http://127.0.0.1:1",
		OpenAIUpstream:    "http://127.0.0.1:1",
		ChatGPTUpstream:   "http://127.0.0.1:1",
		Sink:              sink,
		ZenPassThrough:    true,
		ZenPassRefusal:    func() string { return *why.Load() },
		ZenPassThroughDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, echo)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(p.Handler())
	t.Cleanup(ts.Close)

	c, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "CONNECT opencode.ai:443 HTTP/1.1\r\nHost: opencode.ai:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = c.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), enforced) {
		t.Fatalf("governed CONNECT = %d %q, want 403 naming %q", resp.StatusCode, body, enforced)
	}
	if dials.Load() != 0 || len(sink.all()) != 0 {
		t.Fatalf("a refused tunnel dialled %d times and recorded %d turns", dials.Load(), len(sink.all()))
	}

	none := ""
	why.Store(&none)
	if code, got := connect(t, ts.URL, "opencode.ai:443", nil, "ok"); code != http.StatusOK || got != "OK" {
		t.Fatalf("CONNECT after the refusal lifted = %d %q, want 200 OK", code, got)
	}
}

// TestZenPassThroughOrgRefusalClosesOpenTunnels (v1.49.2 review R2-S4): a
// tunnel open when the organization comes to rule the pass-through out does
// not run on. Kept busy, it is closed once the refusal has stood for
// Limits.Quiet; a new CONNECT is refused at once.
func TestZenPassThroughOrgRefusalClosesOpenTunnels(t *testing.T) {
	var why atomic.Pointer[string]
	none := ""
	why.Store(&none)
	p, _ := zenHoldProxy(t, nil, tunnelpipe.Limits{Quiet: 300 * time.Millisecond, Tick: 10 * time.Millisecond})
	p.zenRefusal = func() string { return *why.Load() }
	ts := httptest.NewServer(p.Handler())
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "http://")
	c, resp := openTunnel(t, addr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %d", resp.StatusCode)
	}
	echoOnce(t, c, "before")
	enforced := "this machine's organization enforces egress"
	why.Store(&enforced)
	if _, resp := openTunnel(t, addr); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CONNECT after the refusal = %d, want 403", resp.StatusCode)
	}
	// Busy: the tunnel never pauses for Quiet, yet it closes.
	closed := false
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := io.WriteString(c, "x"); err != nil {
			closed = true
			break
		}
		if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
			closed = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !closed {
		t.Fatal("an open tunnel ran on after the organization ruled the pass-through out")
	}
	waitFor(t, "the tunnel set to empty", func() bool { return p.zenTunnels.count() == 0 })
}
