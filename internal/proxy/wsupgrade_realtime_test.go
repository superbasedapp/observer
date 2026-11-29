package proxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// Lane W3-REALTIME, the node proxy row (wsupgrade.go): a realtime upgrade
// routed to the org AI Gateway tunnels to the gateway with the HTTP path's
// key substitution once the call site sets the gateway_realtime fact
// (merge-step patch MP-W3-5). On this branch the call site does not set it,
// so the proxy still answers 502; the tunnel itself is exercised directly.

// TestIsRealtimeEndpoint pins the last-segment match of the realtime row.
func TestIsRealtimeEndpoint(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/v1/realtime", true},
		{"/v1/realtime/", true},
		{"/realtime", true},
		{"/openai/v1/Realtime", true},
		{"/v1/realtime/sessions", false}, // the ephemeral-token mint, an HTTP POST
		{"/v1/realtime/client_secrets", false},
		{"/v1/responses", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isRealtimeEndpoint(tc.path); got != tc.want {
			t.Errorf("isRealtimeEndpoint(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

// TestStripCredentialSubprotocols is one case per rule of the subprotocol
// strip: a key-carrying entry goes, the others stay in order, and an
// emptied header is dropped.
func TestStripCredentialSubprotocols(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want string
	}{
		{"none offered", nil, ""},
		{"no credential kept", []string{"realtime, openai-beta.realtime-v1"}, "realtime, openai-beta.realtime-v1"},
		{"the insecure api key entry is dropped", []string{"realtime, openai-insecure-api-key.sk-DEV, openai-beta.realtime-v1"}, "realtime, openai-beta.realtime-v1"},
		{"case-insensitive", []string{"OpenAI-Insecure-Api-Key.sk-DEV"}, ""},
		{"across repeated headers", []string{"realtime", "openai-insecure-api-key.sk-DEV"}, "realtime"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tc.in {
				h.Add("Sec-WebSocket-Protocol", v)
			}
			stripCredentialSubprotocols(h)
			if got := strings.Join(h.Values("Sec-WebSocket-Protocol"), "|"); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// TestGatewayRoutedRealtimeUpgradeTunnels (MP-W3-5 applied): a realtime
// upgrade routed to the org AI Gateway reaches the gateway through the
// proxy's own handler with the virtual key substituted and no developer
// credential (header, ?key= or subprotocol), the WebSocket relays both
// ways, and no api_turns row is written; a non-realtime upgrade routed to
// the gateway is still refused 502.
func TestGatewayRoutedRealtimeUpgradeTunnels(t *testing.T) {
	gw := newWSGateway(t, 0)
	sink := &fakeSink{}
	p := mustGatewayProxy(t, Options{
		Sink:             sink,
		VirtualKeySource: &fakeVirtualKeySource{key: "sbo-vk-secret", gen: 1},
	}, gw.srv.URL+"/ai/openai", nil, terminalHold, false)
	ts := httptest.NewServer(p.Handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	base := "ws" + strings.TrimPrefix(ts.URL, "http")
	c, resp, err := websocket.Dial(ctx, base+"/v1/realtime?model=gpt-realtime&key=DEV-GOOGLE-QUERY", &websocket.DialOptions{
		HTTPHeader:   devHeaders(),
		Subprotocols: []string{"realtime", "openai-insecure-api-key.sk-DEV-SUBPROTOCOL"},
	})
	if err != nil {
		t.Fatalf("dial through the proxy: %v (resp %+v)", err, resp)
	}
	defer func() { _ = c.CloseNow() }()
	if _, msg, err := c.Read(ctx); err != nil || string(msg) != `{"type":"session.created"}` {
		t.Fatalf("first server event %q, %v", msg, err)
	}
	if err := c.Write(ctx, websocket.MessageText, []byte(`{"type":"response.create"}`)); err != nil {
		t.Fatal(err)
	}
	if _, msg, err := c.Read(ctx); err != nil || string(msg) != `echo:{"type":"response.create"}` {
		t.Fatalf("echo %q, %v", msg, err)
	}
	_ = c.Close(websocket.StatusNormalClosure, "")

	hdr, u, hits := gw.seen()
	if hits != 1 || hdr.Get("X-Api-Key") != "sbo-vk-secret" {
		t.Fatalf("gateway hits %d, X-Api-Key %q", hits, hdr.Get("X-Api-Key"))
	}
	for name, vals := range hdr {
		for _, v := range vals {
			if strings.Contains(v, "DEV-") {
				t.Errorf("a developer credential reached the gateway in %s: %q", name, v)
			}
		}
	}
	if u.Path != "/ai/openai/v1/realtime" || u.Query().Has("key") || u.Query().Get("model") != "gpt-realtime" {
		t.Errorf("gateway URL = %s", u)
	}
	if n := len(sink.all()); n != 0 {
		t.Errorf("turns recorded = %d, want 0 (the gateway audits the session)", n)
	}

	// Any other upgrade routed to the gateway is still refused.
	_, resp, err = websocket.Dial(ctx, base+"/v1/other", &websocket.DialOptions{HTTPHeader: devHeaders()})
	if err == nil || resp == nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("a non-realtime upgrade: %v %+v, want 502", err, resp)
	}
	if _, _, hits := gw.seen(); hits != 1 {
		t.Fatalf("the gateway was dialed for a non-realtime upgrade (%d hits)", hits)
	}
}

// wsGateway is a fake org AI Gateway realtime endpoint: it records the
// upgrade request it got, accepts the WebSocket (the "realtime" subprotocol
// if offered), says hello, and echoes each message back until the client
// closes.
type wsGateway struct {
	srv     *httptest.Server
	refuse  int // a non-zero status answers the upgrade with it instead
	mu      sync.Mutex
	hits    int
	header  http.Header
	reqURL  *url.URL
	reqHost string
}

func newWSGateway(t *testing.T, refuse int) *wsGateway {
	t.Helper()
	g := &wsGateway{refuse: refuse}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.hits++
		g.header = r.Header.Clone()
		u := *r.URL
		g.reqURL = &u
		g.reqHost = r.Host
		g.mu.Unlock()
		if g.refuse != 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(g.refuse)
			_, _ = w.Write([]byte(`{"error":{"code":"realtime_disabled"}}`))
			return
		}
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"realtime"}})
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		ctx := r.Context()
		if err := c.Write(ctx, websocket.MessageText, []byte(`{"type":"session.created"}`)); err != nil {
			return
		}
		for {
			typ, msg, err := c.Read(ctx)
			if err != nil {
				return
			}
			if err := c.Write(ctx, typ, append([]byte("echo:"), msg...)); err != nil {
				return
			}
		}
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *wsGateway) seen() (http.Header, *url.URL, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.header, g.reqURL, g.hits
}

// tunnelFront serves every request through serveGatewayRealtimeTunnel to
// the gateway at base, as the patched call site would for a gateway_realtime
// decision.
func tunnelFront(t *testing.T, p *Proxy, base string) *httptest.Server {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.serveGatewayRealtimeTunnel(w, r, u)
	}))
	t.Cleanup(ts.Close)
	return ts
}

// devHeaders are the developer's own credential shapes and hosted identity
// a realtime client could send.
func devHeaders() http.Header {
	h := http.Header{}
	h.Set("Authorization", "Bearer DEV-PROVIDER-TOKEN")
	h.Set("X-Api-Key", "DEV-ANTHROPIC-KEY")
	h.Set("X-Goog-Api-Key", "DEV-GOOGLE-KEY")
	h.Set("Api-Key", "DEV-AZURE-KEY")
	h.Set("X-Session-Id", "sess-local")
	h.Set("X-Superbased-User", "end-user-1")
	h.Set("OpenAI-Beta", "realtime=v1")
	return h
}

// TestGatewayRealtimeTunnel: the tunnel reaches the gateway with the
// virtual key substituted and no developer credential (header, query key or
// subprotocol) or hosted identity, at the gateway's base path, and relays
// the WebSocket both ways.
func TestGatewayRealtimeTunnel(t *testing.T) {
	gw := newWSGateway(t, 0)
	p := mustGatewayProxy(t, Options{
		Sink:             &fakeSink{},
		VirtualKeySource: &fakeVirtualKeySource{key: "sbo-vk-secret", gen: 1},
	}, gw.srv.URL, nil, terminalHold, false)
	front := tunnelFront(t, p, gw.srv.URL+"/ai/openai")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(front.URL, "http") + "/v1/realtime?model=gpt-realtime&key=DEV-GOOGLE-QUERY&sb_session=s1"
	c, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader:   devHeaders(),
		Subprotocols: []string{"realtime", "openai-insecure-api-key.sk-DEV-SUBPROTOCOL", "openai-beta.realtime-v1"},
	})
	if err != nil {
		t.Fatalf("dial through the tunnel: %v", err)
	}
	defer func() { _ = c.CloseNow() }()
	if resp.StatusCode != http.StatusSwitchingProtocols || c.Subprotocol() != "realtime" {
		t.Fatalf("handshake %d, subprotocol %q", resp.StatusCode, c.Subprotocol())
	}

	// Gateway to client, then client to gateway and back.
	if _, msg, err := c.Read(ctx); err != nil || string(msg) != `{"type":"session.created"}` {
		t.Fatalf("first server event %q, %v", msg, err)
	}
	if err := c.Write(ctx, websocket.MessageText, []byte(`{"type":"response.create"}`)); err != nil {
		t.Fatal(err)
	}
	if _, msg, err := c.Read(ctx); err != nil || string(msg) != `echo:{"type":"response.create"}` {
		t.Fatalf("echo %q, %v", msg, err)
	}
	_ = c.Close(websocket.StatusNormalClosure, "")

	hdr, u, hits := gw.seen()
	if hits != 1 {
		t.Fatalf("gateway hits = %d, want 1", hits)
	}
	if got := hdr.Get("X-Api-Key"); got != "sbo-vk-secret" {
		t.Errorf("X-Api-Key = %q, want the virtual key", got)
	}
	for _, h := range []string{"Authorization", "X-Goog-Api-Key", "Api-Key", "X-Session-Id", "X-Superbased-User"} {
		if v := hdr.Get(h); v != "" {
			t.Errorf("%s reached the gateway: %q", h, v)
		}
	}
	for name, vals := range hdr {
		for _, v := range vals {
			if strings.Contains(v, "DEV-") {
				t.Errorf("a developer credential reached the gateway in %s: %q", name, v)
			}
		}
	}
	if got := hdr.Get("Openai-Beta"); got != "realtime=v1" {
		t.Errorf("OpenAI-Beta = %q, want it forwarded", got)
	}
	if got := strings.Join(hdr.Values("Sec-Websocket-Protocol"), ","); got != "realtime, openai-beta.realtime-v1" {
		t.Errorf("subprotocols at the gateway = %q", got)
	}
	if u.Path != "/ai/openai/v1/realtime" {
		t.Errorf("gateway path = %q, want the gateway base path joined", u.Path)
	}
	q := u.Query()
	if q.Get("model") != "gpt-realtime" || q.Has("key") || q.Has("sb_session") {
		t.Errorf("gateway query = %q, want model only", u.RawQuery)
	}
	if n := len(p.sink.(*fakeSink).all()); n != 0 {
		t.Errorf("turns recorded = %d, want 0 (the gateway audits the session)", n)
	}
}

// TestGatewayRealtimeTunnelNeedsAVirtualKey: with no virtual key the tunnel
// answers 502 and dials nothing (fail closed, as the HTTP path).
func TestGatewayRealtimeTunnelNeedsAVirtualKey(t *testing.T) {
	cases := []struct {
		name string
		src  VirtualKeySource
	}{
		{"no key source", nil},
		{"an empty key", &fakeVirtualKeySource{key: ""}},
		{"a key error", &fakeVirtualKeySource{err: errors.New("no key")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gw := newWSGateway(t, 0)
			opts := Options{Sink: &fakeSink{}}
			if tc.src != nil {
				opts.VirtualKeySource = tc.src
			}
			p := mustGatewayProxy(t, opts, gw.srv.URL, nil, terminalHold, false)
			front := tunnelFront(t, p, gw.srv.URL)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(front.URL, "http")+"/v1/realtime", &websocket.DialOptions{HTTPHeader: devHeaders()})
			if err == nil || resp == nil || resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("dial = %v, resp %+v; want a 502", err, resp)
			}
			if _, _, hits := gw.seen(); hits != 0 {
				t.Fatalf("gateway dialed %d times without a virtual key", hits)
			}
		})
	}
}

// TestGatewayRealtimeTunnelRelaysRefusal: the gateway's own refusal (404
// realtime_disabled while the org has realtime off) reaches the client as
// it came.
func TestGatewayRealtimeTunnelRelaysRefusal(t *testing.T) {
	gw := newWSGateway(t, http.StatusNotFound)
	p := mustGatewayProxy(t, Options{
		Sink:             &fakeSink{},
		VirtualKeySource: &fakeVirtualKeySource{key: "sbo-vk-secret", gen: 1},
	}, gw.srv.URL, nil, terminalHold, false)
	front := tunnelFront(t, p, gw.srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(front.URL, "http")+"/v1/realtime?model=m", &websocket.DialOptions{HTTPHeader: devHeaders()})
	if err == nil || resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("dial = %v, resp %+v; want the gateway's 404", err, resp)
	}
	hdr, _, hits := gw.seen()
	if hits != 1 || hdr.Get("X-Api-Key") != "sbo-vk-secret" || hdr.Get("Authorization") != "" {
		t.Fatalf("gateway hits %d, headers %v", hits, hdr)
	}
}
