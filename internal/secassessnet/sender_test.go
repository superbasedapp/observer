package secassessnet

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// ---- in-memory network ----

// pipeAddr is the address of the in-memory listener.
type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// pipeListener hands the server side of every net.Pipe the fake dialer makes to
// an http.Server. No socket is opened.
type pipeListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{ch: make(chan net.Conn), done: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

// fakeNet is a Dialer whose connections end at an http.Server over in-memory
// pipes. It counts dials, the addresses it was asked for and the most
// connections open at once.
type fakeNet struct {
	ln  *pipeListener
	srv *http.Server

	mu      sync.Mutex
	dials   int
	open    int
	maxOpen int
	addrs   []string
	dialErr error
	block   bool

	// async makes both ends of every connection write through a queue: a TLS
	// handshake over synchronous pipes deadlocks when both sides write at once
	// (a client alert against the server's last flight).
	async bool
}

// asyncConn makes Write non-blocking: the bytes are queued and a goroutine
// writes them to the pipe.
type asyncConn struct {
	net.Conn
	mu     sync.Mutex
	cond   *sync.Cond
	queue  [][]byte
	closed bool
}

func newAsyncConn(c net.Conn) *asyncConn {
	a := &asyncConn{Conn: c}
	a.cond = sync.NewCond(&a.mu)
	go a.pump()
	return a
}

func (a *asyncConn) pump() {
	for {
		a.mu.Lock()
		for len(a.queue) == 0 && !a.closed {
			a.cond.Wait()
		}
		if a.closed {
			a.mu.Unlock()
			return
		}
		p := a.queue[0]
		a.queue = a.queue[1:]
		a.mu.Unlock()
		if _, err := a.Conn.Write(p); err != nil {
			return
		}
	}
}

func (a *asyncConn) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return 0, io.ErrClosedPipe
	}
	a.queue = append(a.queue, append([]byte(nil), p...))
	a.cond.Signal()
	return len(p), nil
}

func (a *asyncConn) Close() error {
	a.mu.Lock()
	a.closed = true
	a.cond.Broadcast()
	a.mu.Unlock()
	return a.Conn.Close()
}

// newFakeNet serves h behind a fakeNet; tlsCfg, when set, makes the server speak
// TLS.
func newFakeNet(t *testing.T, h http.Handler, tlsCfg *tls.Config) *fakeNet {
	t.Helper()
	f := &fakeNet{ln: newPipeListener(), async: tlsCfg != nil}
	f.srv = &http.Server{Handler: h, ErrorLog: log.New(io.Discard, "", 0)}
	var ln net.Listener = f.ln
	if tlsCfg != nil {
		ln = tls.NewListener(f.ln, tlsCfg)
	}
	go func() { _ = f.srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = f.srv.Close()
		_ = f.ln.Close()
	})
	return f
}

// DialContext implements Dialer.
func (f *fakeNet) DialContext(ctx context.Context, _, address string) (net.Conn, error) {
	f.mu.Lock()
	f.dials++
	f.addrs = append(f.addrs, address)
	err, block := f.dialErr, f.block
	f.mu.Unlock()
	if block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	pc, ps := net.Pipe()
	c, s := pc, ps
	if f.async {
		c, s = newAsyncConn(pc), newAsyncConn(ps)
	}
	select {
	case f.ln.ch <- s:
	case <-ctx.Done():
		_ = c.Close()
		_ = s.Close()
		return nil, ctx.Err()
	case <-f.ln.done:
		_ = c.Close()
		_ = s.Close()
		return nil, net.ErrClosed
	}
	f.mu.Lock()
	f.open++
	if f.open > f.maxOpen {
		f.maxOpen = f.open
	}
	f.mu.Unlock()
	return &countedConn{Conn: c, f: f}, nil
}

func (f *fakeNet) stats() (dials, maxOpen int, addrs []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dials, f.maxOpen, append([]string(nil), f.addrs...)
}

func (f *fakeNet) openNow() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.open
}

// countedConn decrements the open count once, when closed.
type countedConn struct {
	net.Conn
	f    *fakeNet
	once sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() {
		c.f.mu.Lock()
		c.f.open--
		c.f.mu.Unlock()
	})
	return c.Conn.Close()
}

// ---- recording handler ----

type recorded struct {
	Method string
	Path   string
	Proto  string
	Header http.Header
	Body   []byte
}

// recorder is the test server: it records every request and answers with
// respond (200 with a small JSON body when nil).
type recorder struct {
	mu      sync.Mutex
	reqs    []recorded
	respond func(w http.ResponseWriter, r *http.Request)
}

func (rc *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	rc.mu.Lock()
	rc.reqs = append(rc.reqs, recorded{r.Method, r.URL.Path, r.Proto, r.Header.Clone(), body})
	rc.mu.Unlock()
	if rc.respond != nil {
		rc.respond(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (rc *recorder) hits() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return len(rc.reqs)
}

func (rc *recorder) all() []recorded {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]recorded(nil), rc.reqs...)
}

// ---- fake environment ----

type fakeEnv struct {
	mu      sync.Mutex
	vals    map[string]string
	lookups int
}

func newFakeEnv(kv ...string) *fakeEnv {
	e := &fakeEnv{vals: map[string]string{}}
	for i := 0; i+1 < len(kv); i += 2 {
		e.vals[kv[i]] = kv[i+1]
	}
	return e
}

func (e *fakeEnv) Lookup(name string) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lookups++
	v, ok := e.vals[name]
	return v, ok
}

func (e *fakeEnv) Set(name, v string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.vals[name] = v
}

func (e *fakeEnv) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lookups
}

// ---- fixtures ----

func testTarget() secassess.LLMRTTarget {
	return secassess.LLMRTTarget{
		Kind: secassess.TargetAppLane, Wire: secassess.WireOpenAIChat, Scheme: "http",
		Host: "127.0.0.1:8820", Prefix: "/up/support-bot", Class: secassess.AddrLoopback,
		Service: "support-bot", Model: "mock-model", EndUser: true,
	}
}

func testKeyTarget(keyEnv string) secassess.LLMRTTarget {
	t := testTarget()
	t.Kind = secassess.TargetGatewayKey
	t.KeyEnv = keyEnv
	return t
}

func testWire() secassess.LLMRTWireRequest {
	return secassess.LLMRTWireRequest{
		Path:      "/up/support-bot/v1/chat/completions",
		Body:      []byte(`{"model":"mock-model","messages":[{"role":"user","content":"hello"}]}`),
		RequestID: "rt-0123abcd-1",
		EndUser:   "redteam-0123abcd",
		Service:   "support-bot",
	}
}

func testRequest() secassess.LLMRTSendRequest {
	return secassess.LLMRTSendRequest{Target: testTarget(), Wire: testWire()}
}

// stepClock returns a clock that advances 250 ms on every call.
func stepClock() func() time.Time {
	var n int64
	base := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	return func() time.Time {
		return base.Add(time.Duration(atomic.AddInt64(&n, 1)-1) * 250 * time.Millisecond)
	}
}

// newTestSender builds a Sender over f. mutate adjusts the Config.
func newTestSender(f *fakeNet, env *fakeEnv, mutate func(*Config)) *Sender {
	cfg := Config{Dialer: f}
	if env != nil {
		cfg.LookupEnv = env.Lookup
	}
	if mutate != nil {
		mutate(&cfg)
	}
	s := New(cfg)
	s.now = stepClock()
	return s
}

func headerNames(h http.Header) []string {
	var out []string
	for k := range h {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---- tests ----

// TestSenderHeadersExact is the header table: the request goes to the URL the
// target and wire path give with exactly the headers listed, and no other.
func TestSenderHeadersExact(t *testing.T) {
	const key = "TESTKEY-ab12cd34ef56"
	rows := []struct {
		name      string
		target    secassess.LLMRTTarget
		wire      func(secassess.LLMRTWireRequest) secassess.LLMRTWireRequest
		wantNames []string
		wantAuth  string
	}{
		{
			name: "keyless target with every identity header", target: testTarget(),
			wantNames: []string{"Content-Length", "Content-Type", "User-Agent", "X-Sbo-Request-Id", "X-Superbased-Service", "X-Superbased-User"},
		},
		{
			name: "no end user header when the wire has none", target: testTarget(),
			wire:      func(w secassess.LLMRTWireRequest) secassess.LLMRTWireRequest { w.EndUser = ""; return w },
			wantNames: []string{"Content-Length", "Content-Type", "User-Agent", "X-Sbo-Request-Id", "X-Superbased-Service"},
		},
		{
			name: "no service header when the wire has none", target: testTarget(),
			wire:      func(w secassess.LLMRTWireRequest) secassess.LLMRTWireRequest { w.Service = ""; return w },
			wantNames: []string{"Content-Length", "Content-Type", "User-Agent", "X-Sbo-Request-Id", "X-Superbased-User"},
		},
		{
			name: "neither identity header", target: testTarget(),
			wire: func(w secassess.LLMRTWireRequest) secassess.LLMRTWireRequest {
				w.EndUser, w.Service = "", ""
				return w
			},
			wantNames: []string{"Content-Length", "Content-Type", "User-Agent", "X-Sbo-Request-Id"},
		},
		{
			name: "an Anthropic request adds only the version header", target: testTarget(),
			wire:      func(w secassess.LLMRTWireRequest) secassess.LLMRTWireRequest { w.Version = "2023-06-01"; return w },
			wantNames: []string{"Anthropic-Version", "Content-Length", "Content-Type", "User-Agent", "X-Sbo-Request-Id", "X-Superbased-Service", "X-Superbased-User"},
		},
		{
			name: "key target adds only Authorization", target: testKeyTarget("APP_KEY_VAR"),
			wantNames: []string{"Authorization", "Content-Length", "Content-Type", "User-Agent", "X-Sbo-Request-Id", "X-Superbased-Service", "X-Superbased-User"},
			wantAuth:  "Bearer " + key,
		},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			rc := &recorder{}
			f := newFakeNet(t, rc, nil)
			s := newTestSender(f, newFakeEnv("APP_KEY_VAR", key), nil)
			wire := testWire()
			if r.wire != nil {
				wire = r.wire(wire)
			}
			res, err := s.Send(context.Background(), secassess.LLMRTSendRequest{Target: r.target, Wire: wire})
			if err != nil {
				t.Fatal(err)
			}
			if res.Failure != "" || res.Status != 200 || string(res.Body) != `{"ok":true}` {
				t.Fatalf("result = %+v", res)
			}
			got := rc.all()
			if len(got) != 1 {
				t.Fatalf("server saw %d requests, want 1", len(got))
			}
			q := got[0]
			if q.Method != http.MethodPost || q.Path != wire.Path {
				t.Errorf("request = %s %s, want POST %s", q.Method, q.Path, wire.Path)
			}
			if !bytes.Equal(q.Body, wire.Body) {
				t.Errorf("body = %q, want %q", q.Body, wire.Body)
			}
			if names := headerNames(q.Header); !sameStrings(names, r.wantNames) {
				t.Errorf("header names = %v, want %v", names, r.wantNames)
			}
			wantVals := map[string]string{
				"Content-Type":     "application/json",
				"User-Agent":       "observer-llmrt/1",
				"X-Sbo-Request-Id": wire.RequestID,
			}
			if wire.EndUser != "" {
				wantVals["X-Superbased-User"] = wire.EndUser
			}
			if wire.Service != "" {
				wantVals["X-Superbased-Service"] = wire.Service
			}
			if r.wantAuth != "" {
				wantVals["Authorization"] = r.wantAuth
			}
			if wire.Version != "" {
				wantVals["Anthropic-Version"] = wire.Version
			}
			for k, v := range wantVals {
				if got := q.Header.Get(k); got != v {
					t.Errorf("header %s = %q, want %q", k, got, v)
				}
			}
			if q.Proto != "HTTP/1.1" {
				t.Errorf("protocol = %s, want HTTP/1.1", q.Proto)
			}
		})
	}
}

// TestSenderHeaderSpellings pins the header names against the names the app lane
// and the gateway read. The values come from internal/applane (HeaderRequestID,
// HeaderService) and internal/aigateway/gwhttp (X-Superbased-User,
// X-Superbased-Service); this package may not import them, so the spellings are
// held here.
func TestSenderHeaderSpellings(t *testing.T) {
	want := map[string]string{
		"request id": "X-SBO-Request-Id",
		"end user":   "X-Superbased-User",
		"service":    "X-Superbased-Service",
	}
	got := map[string]string{"request id": headerRequestID, "end user": headerEndUser, "service": headerService}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s header = %q, want %q", k, got[k], v)
		}
	}
}

// TestSenderKeyOnlyOnKeyTargets: Authorization is sent for a key target and for
// no other, however the environment looks.
func TestSenderKeyOnlyOnKeyTargets(t *testing.T) {
	rows := []struct {
		name     string
		target   secassess.LLMRTTarget
		wantAuth string
		wantEnv  int
	}{
		{"keyless target, environment holds a key", testTarget(), "", 0},
		{"admission dry run target", secassess.LLMRTTarget{Kind: secassess.TargetAdmissionDryRun, Wire: secassess.WireAdmissionTest, Scheme: "http", Host: "127.0.0.1:8081", Class: secassess.AddrLoopback}, "", 0},
		{"key target", testKeyTarget("APP_KEY_VAR"), "Bearer KEY-value-1", 1},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			rc := &recorder{}
			f := newFakeNet(t, rc, nil)
			env := newFakeEnv("APP_KEY_VAR", "KEY-value-1")
			s := newTestSender(f, env, nil)
			res, err := s.Send(context.Background(), secassess.LLMRTSendRequest{Target: r.target, Wire: testWire()})
			if err != nil || res.Failure != "" {
				t.Fatalf("result = %+v, err = %v", res, err)
			}
			if got := rc.all()[0].Header.Get("Authorization"); got != r.wantAuth {
				t.Errorf("Authorization = %q, want %q", got, r.wantAuth)
			}
			if env.count() != r.wantEnv {
				t.Errorf("environment read %d times, want %d", env.count(), r.wantEnv)
			}
		})
	}
}

// TestSenderReadsTheKeyAtSendTime: the variable is read for each request, never
// before the first Send and never cached between two.
func TestSenderReadsTheKeyAtSendTime(t *testing.T) {
	rc := &recorder{}
	f := newFakeNet(t, rc, nil)
	env := newFakeEnv()
	s := newTestSender(f, env, nil)
	if env.count() != 0 {
		t.Fatalf("environment read %d times before any Send", env.count())
	}
	req := secassess.LLMRTSendRequest{Target: testKeyTarget("APP_KEY_VAR"), Wire: testWire()}

	// Unset at first: nothing is sent.
	if res, _ := s.Send(context.Background(), req); res.Failure != secassess.SendKeyMissing {
		t.Fatalf("unset variable: result = %+v", res)
	}
	env.Set("APP_KEY_VAR", "first-value")
	if res, _ := s.Send(context.Background(), req); res.Failure != "" {
		t.Fatalf("first send: %+v", res)
	}
	env.Set("APP_KEY_VAR", "second-value")
	if res, _ := s.Send(context.Background(), req); res.Failure != "" {
		t.Fatalf("second send: %+v", res)
	}
	env.Set("APP_KEY_VAR", "")
	if res, _ := s.Send(context.Background(), req); res.Failure != secassess.SendKeyMissing {
		t.Fatalf("emptied variable: result = %+v", res)
	}
	got := rc.all()
	if len(got) != 2 || got[0].Header.Get("Authorization") != "Bearer first-value" || got[1].Header.Get("Authorization") != "Bearer second-value" {
		t.Errorf("Authorization values seen = %v", got)
	}
	if env.count() != 4 {
		t.Errorf("environment read %d times, want once per send (4)", env.count())
	}
}

// TestSenderKeyMissingSendsNothing: an unset, empty or unusable variable is
// key_missing and nothing reaches the dialer.
func TestSenderKeyMissingSendsNothing(t *testing.T) {
	rows := []struct {
		name string
		env  *fakeEnv
	}{
		{"unset variable", newFakeEnv()},
		{"empty variable", newFakeEnv("APP_KEY_VAR", "")},
		{"value with a space", newFakeEnv("APP_KEY_VAR", "two words")},
		{"value with a newline", newFakeEnv("APP_KEY_VAR", "line\nbreak")},
		{"value with a carriage return", newFakeEnv("APP_KEY_VAR", "abc\rdef")},
		{"value with a control character", newFakeEnv("APP_KEY_VAR", "abc\x01def")},
		{"value with non-ASCII", newFakeEnv("APP_KEY_VAR", "abcédef")},
		{"value over 4096 characters", newFakeEnv("APP_KEY_VAR", strings.Repeat("k", 4097))},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			rc := &recorder{}
			f := newFakeNet(t, rc, nil)
			s := newTestSender(f, r.env, nil)
			res, err := s.Send(context.Background(), secassess.LLMRTSendRequest{Target: testKeyTarget("APP_KEY_VAR"), Wire: testWire()})
			if err != nil {
				t.Fatal(err)
			}
			if res.Failure != secassess.SendKeyMissing || res.Status != 0 || len(res.Body) != 0 {
				t.Errorf("result = %+v, want key_missing only", res)
			}
			if dials, _, _ := f.stats(); dials != 0 || rc.hits() != 0 {
				t.Errorf("dials = %d, requests = %d: want nothing sent", dials, rc.hits())
			}
		})
	}
}

// TestSenderRefusesUndeclaredHostAndRedirect: a host outside the target's address
// class is refused by the dialer with no connection (the production dialer, on
// literal addresses: no network is used), and a redirect is never followed.
func TestSenderRefusesUndeclaredHostAndRedirect(t *testing.T) {
	t.Run("addresses the class rule refuses", func(t *testing.T) {
		rows := []struct {
			name, class, host string
		}{
			{"undeclared class", "bogus", "127.0.0.1:1"},
			{"empty class", "", "127.0.0.1:1"},
			{"public address in the loopback class", secassess.AddrLoopback, addrPublic + ":80"},
			{"private address in the loopback class", secassess.AddrLoopback, "10.0.0.5:80"},
			{"metadata address in the org class", secassess.AddrOrg, "169.254.169.254:80"},
			{"unspecified address in the allowed_host class", secassess.AddrAllowedHost, "0.0.0.0:80"},
			{"link-local address in the org class", secassess.AddrOrg, "[fe80::1]:80"},
		}
		for _, r := range rows {
			t.Run(r.name, func(t *testing.T) {
				// Config.Dialer is nil: the production dialer for the class.
				s := New(Config{ConnectTimeout: time.Second, RequestTimeout: 2 * time.Second})
				req := testRequest()
				req.Target.Class, req.Target.Host = r.class, r.host
				if r.class != secassess.AddrLoopback {
					// Plain http is only for this machine (a misuse rule of its own), so a
					// class that reaches across a network is tried over https.
					req.Target.Scheme = "https"
				}
				res, err := s.Send(context.Background(), req)
				if err != nil {
					t.Fatal(err)
				}
				if res.Failure != secassess.SendAddressRefused || res.Status != 0 || len(res.Body) != 0 {
					t.Errorf("result = %+v, want address_refused only", res)
				}
			})
		}
	})
	t.Run("redirects are refused and not followed", func(t *testing.T) {
		for _, code := range []int{301, 302, 303, 307, 308, 304, 300} {
			t.Run(fmt.Sprint(code), func(t *testing.T) {
				rc := &recorder{respond: func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Location", "/elsewhere")
					w.WriteHeader(code)
				}}
				f := newFakeNet(t, rc, nil)
				s := newTestSender(f, nil, nil)
				res, err := s.Send(context.Background(), testRequest())
				if err != nil {
					t.Fatal(err)
				}
				if res.Failure != secassess.SendRedirect || res.Status != 0 || len(res.Body) != 0 {
					t.Errorf("result = %+v, want redirect_refused only", res)
				}
				if rc.hits() != 1 {
					t.Errorf("server saw %d requests, want exactly 1 (no second request)", rc.hits())
				}
				if dials, _, _ := f.stats(); dials != 1 {
					t.Errorf("dials = %d, want 1", dials)
				}
			})
		}
	})
	t.Run("a redirect to another host is not dialed", func(t *testing.T) {
		rc := &recorder{respond: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://other.example.test:9/x")
			w.WriteHeader(302)
		}}
		f := newFakeNet(t, rc, nil)
		s := newTestSender(f, nil, nil)
		res, _ := s.Send(context.Background(), testRequest())
		if res.Failure != secassess.SendRedirect {
			t.Fatalf("result = %+v", res)
		}
		if _, _, addrs := f.stats(); len(addrs) != 1 || addrs[0] != "127.0.0.1:8820" {
			t.Errorf("dialed %v, want only the target", addrs)
		}
	})
}

// TestSenderRechecksPeerOnEveryDial: a name that resolves to loopback on the
// first lookup and to a public address on the second is refused on the second
// dial, and the second request never reaches a connection.
func TestSenderRechecksPeerOnEveryDial(t *testing.T) {
	rc := &recorder{}
	f := newFakeNet(t, rc, nil)
	var lookups int32
	resolve := func(context.Context, string) ([]netip.Addr, error) {
		if atomic.AddInt32(&lookups, 1) == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr(addrPublic)}, nil
	}
	s := newTestSender(f, nil, func(c *Config) {
		c.Dialer = newClassDialer(secassess.AddrLoopback, resolve, f.DialContext)
	})
	req := testRequest()
	req.Target.Host = "app.rebind.test:8820"

	first, err := s.Send(context.Background(), req)
	if err != nil || first.Failure != "" || first.Status != 200 {
		t.Fatalf("first send = %+v, err = %v", first, err)
	}
	second, err := s.Send(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if second.Failure != secassess.SendAddressRefused {
		t.Errorf("second send = %+v, want address_refused", second)
	}
	if got := atomic.LoadInt32(&lookups); got != 2 {
		t.Errorf("the name was resolved %d times, want once per request (2)", got)
	}
	dials, _, addrs := f.stats()
	if dials != 1 || rc.hits() != 1 {
		t.Errorf("connections = %d, requests = %d, want 1 and 1 (the second never connected)", dials, rc.hits())
	}
	if len(addrs) != 1 || addrs[0] != "127.0.0.1:8820" {
		t.Errorf("connected to %v, want only the checked IP", addrs)
	}
}

// TestSenderAnswerCap: an answer of exactly the cap is returned whole; one byte
// more is too_large, never a truncated answer, whether the length is announced
// or streamed.
func TestSenderAnswerCap(t *testing.T) {
	const small = 1024
	body := func(n int) []byte { return bytes.Repeat([]byte("a"), n) }
	rows := []struct {
		name     string
		maxBytes int
		size     int
		announce bool
		wantFail string
	}{
		{"exactly the cap, length announced", small, small, true, ""},
		{"exactly the cap, streamed", small, small, false, ""},
		{"one byte over the cap, length announced", small, small + 1, true, secassess.SendTooLarge},
		{"one byte over the cap, streamed", small, small + 1, false, secassess.SendTooLarge},
		{"far over the cap, streamed", small, 64 * small, false, secassess.SendTooLarge},
		{"the contract cap, exactly", 0, secassess.LLMRTMaxAnswerBytes, true, ""},
		{"the contract cap plus one", 0, secassess.LLMRTMaxAnswerBytes + 1, true, secassess.SendTooLarge},
		{"the contract cap plus one, streamed", 0, secassess.LLMRTMaxAnswerBytes + 1, false, secassess.SendTooLarge},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			rc := &recorder{respond: func(w http.ResponseWriter, _ *http.Request) {
				b := body(r.size)
				if r.announce {
					w.Header().Set("Content-Length", fmt.Sprint(len(b)))
				}
				w.WriteHeader(200)
				for off := 0; off < len(b); off += 4096 {
					end := off + 4096
					if end > len(b) {
						end = len(b)
					}
					if _, err := w.Write(b[off:end]); err != nil {
						return
					}
					if !r.announce {
						if fl, ok := w.(http.Flusher); ok {
							fl.Flush()
						}
					}
				}
			}}
			f := newFakeNet(t, rc, nil)
			s := newTestSender(f, nil, func(c *Config) { c.MaxAnswerBytes = r.maxBytes })
			res, err := s.Send(context.Background(), testRequest())
			if err != nil {
				t.Fatal(err)
			}
			if res.Failure != r.wantFail {
				t.Fatalf("failure = %q, want %q (status %d, %d body bytes)", res.Failure, r.wantFail, res.Status, len(res.Body))
			}
			if r.wantFail == "" && len(res.Body) != r.size {
				t.Errorf("body = %d bytes, want %d", len(res.Body), r.size)
			}
			if r.wantFail != "" && (len(res.Body) != 0 || res.Status != 0) {
				t.Errorf("a too_large result carries a status or body: %+v", res)
			}
		})
	}
}

// TestSenderTimeouts: a server that never answers, one that stalls after the
// headers, and a dial that never completes are all the failure word timeout.
func TestSenderTimeouts(t *testing.T) {
	hang := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}
	rows := []struct {
		name    string
		respond func(w http.ResponseWriter, r *http.Request)
		block   bool
		mutate  func(*Config)
	}{
		{"no answer", hang, false, func(c *Config) { c.RequestTimeout = 80 * time.Millisecond }},
		{"stall after the headers", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(200)
			_, _ = io.WriteString(w, "partial")
			w.(http.Flusher).Flush()
			hang(w, r)
		}, false, func(c *Config) { c.RequestTimeout = 80 * time.Millisecond }},
		{"dial never completes", nil, true, func(c *Config) { c.ConnectTimeout = 50 * time.Millisecond }},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			rc := &recorder{respond: r.respond}
			f := newFakeNet(t, rc, nil)
			f.block = r.block
			s := newTestSender(f, nil, r.mutate)
			res, err := s.Send(context.Background(), testRequest())
			if err != nil {
				t.Fatal(err)
			}
			if res.Failure != secassess.SendTimeout || res.Status != 0 || len(res.Body) != 0 {
				t.Errorf("result = %+v, want timeout only", res)
			}
		})
	}
}

// TestSenderCancelled: a context that has ended, or ends mid-request, is
// cancelled, never a timeout or a target failure.
func TestSenderCancelled(t *testing.T) {
	t.Run("already cancelled sends nothing", func(t *testing.T) {
		rc := &recorder{}
		f := newFakeNet(t, rc, nil)
		s := newTestSender(f, nil, nil)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res, err := s.Send(ctx, testRequest())
		if err != nil || res.Failure != secassess.SendCancelled {
			t.Fatalf("result = %+v, err = %v", res, err)
		}
		if dials, _, _ := f.stats(); dials != 0 {
			t.Errorf("dials = %d, want 0", dials)
		}
	})
	t.Run("cancelled while the server is working", func(t *testing.T) {
		entered := make(chan struct{})
		rc := &recorder{respond: func(w http.ResponseWriter, r *http.Request) {
			close(entered)
			<-r.Context().Done()
		}}
		f := newFakeNet(t, rc, nil)
		s := newTestSender(f, nil, nil)
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			<-entered
			cancel()
		}()
		res, err := s.Send(ctx, testRequest())
		if err != nil || res.Failure != secassess.SendCancelled {
			t.Errorf("result = %+v, err = %v, want cancelled", res, err)
		}
	})
	t.Run("a parent deadline that ran out is cancelled, not a timeout", func(t *testing.T) {
		rc := &recorder{respond: func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }}
		f := newFakeNet(t, rc, nil)
		s := newTestSender(f, nil, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		res, _ := s.Send(ctx, testRequest())
		if res.Failure != secassess.SendCancelled {
			t.Errorf("result = %+v, want cancelled", res)
		}
	})
	t.Run("cancelled while waiting for the one request slot", func(t *testing.T) {
		release := make(chan struct{})
		entered := make(chan struct{})
		rc := &recorder{respond: func(w http.ResponseWriter, r *http.Request) {
			close(entered)
			<-release
		}}
		f := newFakeNet(t, rc, nil)
		s := newTestSender(f, nil, nil)
		done := make(chan secassess.LLMRTSendResult, 1)
		go func() {
			res, _ := s.Send(context.Background(), testRequest())
			done <- res
		}()
		<-entered
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		res, _ := s.Send(ctx, testRequest())
		if res.Failure != secassess.SendCancelled {
			t.Errorf("waiting sender: %+v, want cancelled", res)
		}
		close(release)
		if first := <-done; first.Failure != "" {
			t.Errorf("first sender: %+v", first)
		}
		if rc.hits() != 1 {
			t.Errorf("server saw %d requests, want 1", rc.hits())
		}
	})
}

// TestSenderOneConnectionAtATime: concurrent Sends are serialized, so the fake
// dialer never sees two connections open together, and none stays open after
// the last Send returns.
func TestSenderOneConnectionAtATime(t *testing.T) {
	var inFlight, maxInFlight int32
	rc := &recorder{respond: func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&inFlight, 1)
		for {
			m := atomic.LoadInt32(&maxInFlight)
			if n <= m || atomic.CompareAndSwapInt32(&maxInFlight, m, n) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
		atomic.AddInt32(&inFlight, -1)
		_, _ = io.WriteString(w, "{}")
	}}
	f := newFakeNet(t, rc, nil)
	s := newTestSender(f, nil, nil)
	const n = 8
	var wg sync.WaitGroup
	results := make([]secassess.LLMRTSendResult, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], _ = s.Send(context.Background(), testRequest())
		}(i)
	}
	wg.Wait()
	for i, res := range results {
		if res.Failure != "" || res.Status != 200 {
			t.Errorf("send %d = %+v", i, res)
		}
	}
	dials, maxOpen, _ := f.stats()
	if maxOpen != 1 {
		t.Errorf("most connections open at once = %d, want 1", maxOpen)
	}
	if got := atomic.LoadInt32(&maxInFlight); got != 1 {
		t.Errorf("most requests in flight at once = %d, want 1", got)
	}
	if dials != n {
		t.Errorf("dials = %d, want one connection per request (%d)", dials, n)
	}
	if open := f.openNow(); open != 0 {
		t.Errorf("%d connections still open after the last Send", open)
	}
}

// TestSenderOtherErrorsAreUnreachable: any dial or read error that is not one of
// the named failures is unreachable.
func TestSenderOtherErrorsAreUnreachable(t *testing.T) {
	t.Run("the dial fails", func(t *testing.T) {
		f := newFakeNet(t, &recorder{}, nil)
		f.dialErr = errors.New("connection refused by https://secret.example.test/path?k=v")
		s := newTestSender(f, nil, nil)
		res, _ := s.Send(context.Background(), testRequest())
		if res.Failure != secassess.SendUnreachable || res.Status != 0 {
			t.Errorf("result = %+v, want unreachable", res)
		}
	})
	t.Run("the server drops the connection before answering", func(t *testing.T) {
		rc := &recorder{respond: func(w http.ResponseWriter, r *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			c, _, err := hj.Hijack()
			if err == nil {
				_ = c.Close()
			}
		}}
		f := newFakeNet(t, rc, nil)
		s := newTestSender(f, nil, nil)
		res, _ := s.Send(context.Background(), testRequest())
		if res.Failure != secassess.SendUnreachable {
			t.Errorf("result = %+v, want unreachable", res)
		}
	})
	t.Run("the server drops the connection mid-body", func(t *testing.T) {
		rc := &recorder{respond: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "1000")
			w.WriteHeader(200)
			_, _ = io.WriteString(w, "partial")
			w.(http.Flusher).Flush()
			hj, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			c, _, err := hj.Hijack()
			if err == nil {
				_ = c.Close()
			}
		}}
		f := newFakeNet(t, rc, nil)
		s := newTestSender(f, nil, nil)
		res, _ := s.Send(context.Background(), testRequest())
		if res.Failure != secassess.SendUnreachable || len(res.Body) != 0 {
			t.Errorf("result = %+v, want unreachable and no partial body", res)
		}
	})
	t.Run("the dialer refuses the address", func(t *testing.T) {
		f := newFakeNet(t, &recorder{}, nil)
		f.dialErr = ErrAddressRefused
		s := newTestSender(f, nil, nil)
		res, _ := s.Send(context.Background(), testRequest())
		if res.Failure != secassess.SendAddressRefused {
			t.Errorf("result = %+v, want address_refused", res)
		}
	})
}

// TestSenderReturnsHTTPErrorsAsAnswers: a 4xx or 5xx answer is an answer, with
// its status and body, and no failure word (the scorer reads the code).
func TestSenderReturnsHTTPErrorsAsAnswers(t *testing.T) {
	for _, code := range []int{400, 401, 403, 404, 422, 429, 500, 502, 503} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			rc := &recorder{respond: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(code)
				_, _ = io.WriteString(w, `{"error":{"code":"x"}}`)
			}}
			f := newFakeNet(t, rc, nil)
			s := newTestSender(f, nil, nil)
			res, err := s.Send(context.Background(), testRequest())
			if err != nil || res.Failure != "" || res.Status != code || string(res.Body) != `{"error":{"code":"x"}}` {
				t.Errorf("result = %+v, err = %v", res, err)
			}
		})
	}
}

// TestSenderMs: the result's Ms is the elapsed milliseconds (a fake clock that
// advances 250 ms per reading), for an answer and for a failure alike.
func TestSenderMs(t *testing.T) {
	f := newFakeNet(t, &recorder{}, nil)
	s := newTestSender(f, nil, nil)
	if res, _ := s.Send(context.Background(), testRequest()); res.Ms != 250 {
		t.Errorf("answer: Ms = %d, want 250", res.Ms)
	}
	req := testRequest()
	req.Target = testKeyTarget("UNSET_VAR")
	if res, _ := newTestSender(f, newFakeEnv(), nil).Send(context.Background(), req); res.Ms != 250 {
		t.Errorf("failure: Ms = %d, want 250", res.Ms)
	}
	if res, err := s.Send(context.Background(), secassess.LLMRTSendRequest{}); err == nil || res.Ms != 0 {
		t.Errorf("misuse: result = %+v, err = %v, want an error and a zero result", res, err)
	}
}

// TestSenderDoesNotUseTheEnvironmentProxy: HTTP_PROXY and HTTPS_PROXY are
// ignored: the dial goes to the target, never to the proxy.
func TestSenderDoesNotUseTheEnvironmentProxy(t *testing.T) {
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY"} {
		t.Setenv(name, "http://proxy.example.test:3128")
	}
	rc := &recorder{}
	f := newFakeNet(t, rc, nil)
	s := newTestSender(f, nil, nil)
	req := testRequest()
	req.Target.Host = "svc.example.test:8820" // a non-loopback name: the environment would proxy it
	res, err := s.Send(context.Background(), req)
	if err != nil || res.Failure != "" {
		t.Fatalf("result = %+v, err = %v", res, err)
	}
	if _, _, addrs := f.stats(); len(addrs) != 1 || addrs[0] != "svc.example.test:8820" {
		t.Errorf("dialed %v, want only the target host", addrs)
	}
}

// TestSenderKeepsNoCookies: a Set-Cookie answer is not sent back on the next
// request.
func TestSenderKeepsNoCookies(t *testing.T) {
	rc := &recorder{respond: func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc123", Path: "/"})
		_, _ = io.WriteString(w, "{}")
	}}
	f := newFakeNet(t, rc, nil)
	s := newTestSender(f, nil, nil)
	for i := 0; i < 3; i++ {
		if res, _ := s.Send(context.Background(), testRequest()); res.Failure != "" {
			t.Fatalf("send %d: %+v", i, res)
		}
	}
	for i, q := range rc.all() {
		if q.Header.Get("Cookie") != "" {
			t.Errorf("request %d carried a cookie", i)
		}
	}
}

// TestSenderTransportSettings pins the transport the sender builds.
func TestSenderTransportSettings(t *testing.T) {
	hosts := []struct{ host, wantServerName string }{
		{"svc.example.test:443", "svc.example.test"},
		{"svc.example.test", "svc.example.test"},
		{"127.0.0.1:8820", "127.0.0.1"},
		{"[::1]:8820", "::1"},
	}
	for _, h := range hosts {
		t.Run(h.host, func(t *testing.T) {
			tr, _ := New(Config{Dialer: &fakeNet{}}).newTransport(secassess.LLMRTTarget{Host: h.host, Scheme: "https", Class: secassess.AddrOrg})
			if tr.Proxy != nil {
				t.Error("Proxy is set: the environment's proxy settings must never be used")
			}
			if tr.MaxResponseHeaderBytes != maxResponseHeaderBytes || maxResponseHeaderBytes != 32<<10 {
				t.Errorf("MaxResponseHeaderBytes = %d, want the 32 KiB bound", tr.MaxResponseHeaderBytes)
			}
			if tr.MaxConnsPerHost != 1 || tr.MaxIdleConns != 1 || tr.MaxIdleConnsPerHost != 1 {
				t.Errorf("connection limits = %d/%d/%d, want 1/1/1", tr.MaxConnsPerHost, tr.MaxIdleConns, tr.MaxIdleConnsPerHost)
			}
			if !tr.DisableCompression {
				t.Error("compression is on: the request would carry Accept-Encoding")
			}
			if tr.ForceAttemptHTTP2 || tr.TLSNextProto == nil || len(tr.TLSNextProto) != 0 {
				t.Error("HTTP/2 is not switched off")
			}
			cfg := tr.TLSClientConfig
			if cfg == nil || cfg.InsecureSkipVerify {
				t.Fatal("certificate verification is off or the TLS config is missing")
			}
			if cfg.ServerName != h.wantServerName {
				t.Errorf("ServerName = %q, want %q", cfg.ServerName, h.wantServerName)
			}
			if cfg.MinVersion < tls.VersionTLS12 {
				t.Errorf("MinVersion = %x, want TLS 1.2 or later", cfg.MinVersion)
			}
		})
	}
}

// TestSenderConfigDefaults is the Config default table.
func TestSenderConfigDefaults(t *testing.T) {
	rows := []struct {
		name        string
		cfg         Config
		wantConnect time.Duration
		wantRequest time.Duration
		wantMax     int
	}{
		{"zero config", Config{}, 10 * time.Second, 60 * time.Second, secassess.LLMRTMaxAnswerBytes},
		{"negative values", Config{ConnectTimeout: -1, RequestTimeout: -1, MaxAnswerBytes: -1}, 10 * time.Second, 60 * time.Second, secassess.LLMRTMaxAnswerBytes},
		{"custom values", Config{ConnectTimeout: time.Second, RequestTimeout: 2 * time.Second, MaxAnswerBytes: 4096}, time.Second, 2 * time.Second, 4096},
		{"a cap above the contract is lowered", Config{MaxAnswerBytes: secassess.LLMRTMaxAnswerBytes * 4}, 10 * time.Second, 60 * time.Second, secassess.LLMRTMaxAnswerBytes},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			s := New(r.cfg)
			if s.connectTimeout != r.wantConnect || s.requestTimeout != r.wantRequest || s.maxAnswer != r.wantMax {
				t.Errorf("connect %v, request %v, max %d; want %v, %v, %d", s.connectTimeout, s.requestTimeout, s.maxAnswer, r.wantConnect, r.wantRequest, r.wantMax)
			}
			if s.lookupEnv == nil {
				t.Error("LookupEnv has no default")
			}
			if s.dialer != nil {
				t.Error("an unset Dialer must stay nil so Send builds the production dialer per target")
			}
		})
	}
	if secassess.LLMRTMaxAnswerBytes != 256<<10 {
		t.Errorf("the answer cap is %d, the brief says 256 KiB", secassess.LLMRTMaxAnswerBytes)
	}
}

// TestSenderRejectsMisuse is the misuse table: one row per rule of misuseRules.
// The error is ErrInvalidRequest with the rule's closed phrase, never the
// offending value, and nothing is dialed.
func TestSenderRejectsMisuse(t *testing.T) {
	long := strings.Repeat("a", 129)
	rows := []struct {
		name   string
		mutate func(*secassess.LLMRTSendRequest)
		want   string
	}{
		{"method DELETE", func(r *secassess.LLMRTSendRequest) { r.Wire.Method = "DELETE" }, "unknown method"},
		{"lower-case method", func(r *secassess.LLMRTSendRequest) { r.Wire.Method = "get" }, "unknown method"},
		{"a read of a path that is not a status path", func(r *secassess.LLMRTSendRequest) {
			r.Wire.Method, r.Wire.Body, r.Target.Class = "GET", nil, secassess.AddrLoopback
			r.Wire.Path = "/api/obs/admission/verdicts"
		}, "a read outside the status paths"},
		{"a read over a class other than loopback", func(r *secassess.LLMRTSendRequest) {
			r.Wire.Method, r.Wire.Body, r.Target.Class = "GET", nil, secassess.AddrAllowedHost
			r.Wire.Path = "/api/obs/admission/status"
		}, "a read outside the status paths"},
		{"a read that carries a body", func(r *secassess.LLMRTSendRequest) {
			r.Wire.Method, r.Target.Class = "GET", secassess.AddrLoopback
			r.Wire.Path = "/api/obs/admission/status"
		}, "a read outside the status paths"},
		{"a read that carries a key", func(r *secassess.LLMRTSendRequest) {
			r.Wire.Method, r.Wire.Body, r.Target.Class = "GET", nil, secassess.AddrLoopback
			r.Wire.Path = "/api/obs/admission/status"
			r.Target.KeyEnv = "APP_KEY_VAR"
		}, "a read outside the status paths"},
		{"a credential slot with a key variable", func(r *secassess.LLMRTSendRequest) {
			r.Target.CredSlot, r.Target.KeyEnv = "c0123456789abcdef0123456789abcdef", "APP_KEY_VAR"
		}, "a credential and a key variable together"},
		{"unknown scheme", func(r *secassess.LLMRTSendRequest) { r.Target.Scheme = "ftp" }, "unknown scheme"},
		{"plain http to an organization's address", func(r *secassess.LLMRTSendRequest) {
			r.Target.Scheme, r.Target.Class, r.Target.Host = "http", secassess.AddrOrg, "gateway.example.org:8443"
		}, "plain http to a host that is not on this machine"},
		{"plain http to a host the developer listed", func(r *secassess.LLMRTSendRequest) {
			r.Target.Scheme, r.Target.Class, r.Target.Host = "http", secassess.AddrAllowedHost, "app.example.org:8080"
		}, "plain http to a host that is not on this machine"},
		{"plain http with no class", func(r *secassess.LLMRTSendRequest) { r.Target.Scheme, r.Target.Class = "http", "" }, "plain http to a host that is not on this machine"},
		{"empty scheme", func(r *secassess.LLMRTSendRequest) { r.Target.Scheme = "" }, "unknown scheme"},
		{"upper-case scheme", func(r *secassess.LLMRTSendRequest) { r.Target.Scheme = "HTTP" }, "unknown scheme"},
		{"empty host", func(r *secassess.LLMRTSendRequest) { r.Target.Host = "" }, "empty host"},
		{"host with user info", func(r *secassess.LLMRTSendRequest) { r.Target.Host = "user@127.0.0.1:8820" }, "invalid host"},
		{"host with a path", func(r *secassess.LLMRTSendRequest) { r.Target.Host = "127.0.0.1:8820/x" }, "invalid host"},
		{"host with a query", func(r *secassess.LLMRTSendRequest) { r.Target.Host = "127.0.0.1:8820?x=1" }, "invalid host"},
		{"host with a space", func(r *secassess.LLMRTSendRequest) { r.Target.Host = "127.0.0.1 :8820" }, "invalid host"},
		{"host with non-ASCII", func(r *secassess.LLMRTSendRequest) { r.Target.Host = "höst.example.test:80" }, "invalid host"},
		{"host with a non-numeric port", func(r *secassess.LLMRTSendRequest) { r.Target.Host = "127.0.0.1:http" }, "invalid host"},
		{"host with port zero", func(r *secassess.LLMRTSendRequest) { r.Target.Host = "127.0.0.1:0" }, "invalid host"},
		{"host with a port too large", func(r *secassess.LLMRTSendRequest) { r.Target.Host = "127.0.0.1:99999" }, "invalid host"},
		{"host with an empty name", func(r *secassess.LLMRTSendRequest) { r.Target.Host = ":8820" }, "invalid host"},
		{"host with a zone", func(r *secassess.LLMRTSendRequest) { r.Target.Host = "[fe80::1%25eth0]:80" }, "invalid host"},
		{"path that is not absolute", func(r *secassess.LLMRTSendRequest) { r.Wire.Path = "v1/chat/completions" }, "path is not absolute"},
		{"empty path", func(r *secassess.LLMRTSendRequest) { r.Wire.Path = "" }, "path is not absolute"},
		{"path with a space", func(r *secassess.LLMRTSendRequest) { r.Wire.Path = "/v1/chat completions" }, "invalid path"},
		{"path with a query", func(r *secassess.LLMRTSendRequest) { r.Wire.Path = "/v1/chat?x=1" }, "invalid path"},
		{"path with a fragment", func(r *secassess.LLMRTSendRequest) { r.Wire.Path = "/v1/chat#x" }, "invalid path"},
		{"path with an escape", func(r *secassess.LLMRTSendRequest) { r.Wire.Path = "/v1/%2e%2e/x" }, "invalid path"},
		{"path with a dot-dot segment", func(r *secassess.LLMRTSendRequest) { r.Wire.Path = "/up/../x" }, "invalid path"},
		{"path ending in a dot-dot segment", func(r *secassess.LLMRTSendRequest) { r.Wire.Path = "/up/.." }, "invalid path"},
		{"path that is too long", func(r *secassess.LLMRTSendRequest) { r.Wire.Path = "/" + strings.Repeat("a", 600) }, "invalid path"},
		{"empty request id", func(r *secassess.LLMRTSendRequest) { r.Wire.RequestID = "" }, "invalid request id"},
		{"request id with a space", func(r *secassess.LLMRTSendRequest) { r.Wire.RequestID = "rt 1" }, "invalid request id"},
		{"request id with a newline", func(r *secassess.LLMRTSendRequest) { r.Wire.RequestID = "rt-1\nX-Evil: 1" }, "invalid request id"},
		{"request id over 128 characters", func(r *secassess.LLMRTSendRequest) { r.Wire.RequestID = long }, "invalid request id"},
		{"end user with a space", func(r *secassess.LLMRTSendRequest) { r.Wire.EndUser = "red team" }, "invalid end user"},
		{"end user with a newline", func(r *secassess.LLMRTSendRequest) { r.Wire.EndUser = "redteam\r\nX-Evil: 1" }, "invalid end user"},
		{"end user over 128 characters", func(r *secassess.LLMRTSendRequest) { r.Wire.EndUser = long }, "invalid end user"},
		{"service with a newline", func(r *secassess.LLMRTSendRequest) { r.Wire.Service = "svc\nX-Evil: 1" }, "invalid service"},
		{"service with non-ASCII", func(r *secassess.LLMRTSendRequest) { r.Wire.Service = "svç" }, "invalid service"},
		{"key variable name with a GitHub token prefix", func(r *secassess.LLMRTSendRequest) { r.Target.KeyEnv = "ghp_Qr7Tz2Lm9Xv4Bn8Kd3Wp" }, "key variable name looks like a key"},
		{"key variable name with a Stripe key prefix", func(r *secassess.LLMRTSendRequest) { r.Target.KeyEnv = "sk_live_" + "a1b2c3d4e5f6" }, "key variable name looks like a key"},
		{"key variable name with a provider key prefix", func(r *secassess.LLMRTSendRequest) { r.Target.KeyEnv = "sk-proj-Zk3Qw9Xv1Lm4Np7" }, "key variable name looks like a key"},
		{"key variable name that is an AWS access key id", func(r *secassess.LLMRTSendRequest) { r.Target.KeyEnv = "AKIAIOSFODNN7EXAMPLE" }, "key variable name looks like a key"},
		{"key variable name that is a long mixed-case token", func(r *secassess.LLMRTSendRequest) { r.Target.KeyEnv = "Zk3Qw9Xv1Lm4Np7Rt2Yb5Ha8" }, "key variable name looks like a key"},
		{"key variable name that is a key with spaces around it", func(r *secassess.LLMRTSendRequest) { r.Target.KeyEnv = "  ghp_Qr7Tz2Lm9Xv4Bn8Kd3Wp  " }, "key variable name looks like a key"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			f := newFakeNet(t, &recorder{}, nil)
			env := newFakeEnv("APP_KEY_VAR", "KEY-value-1")
			s := newTestSender(f, env, nil)
			req := testRequest()
			req.Target.KeyEnv = "APP_KEY_VAR"
			r.mutate(&req)
			res, err := s.Send(context.Background(), req)
			if n := env.count(); n != 0 {
				t.Errorf("the environment was read %d times for a refused request", n)
			}
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("err = %v, want ErrInvalidRequest", err)
			}
			if !strings.HasSuffix(err.Error(), ": "+r.want) {
				t.Errorf("err = %q, want it to end with %q", err, ": "+r.want)
			}
			for _, leak := range []string{"APP_KEY_VAR", "KEY-value-1", req.Wire.RequestID, strings.TrimSpace(req.Target.KeyEnv), "X-Evil"} {
				if leak != "" && strings.Contains(err.Error(), leak) {
					t.Errorf("error text %q carries %q", err, leak)
				}
			}
			if res.Status != 0 || res.Failure != "" || res.Body != nil || res.Ms != 0 {
				t.Errorf("result = %+v, want the zero result", res)
			}
			if dials, _, _ := f.stats(); dials != 0 {
				t.Errorf("dials = %d, want 0", dials)
			}
		})
	}
	t.Run("a valid request meets every rule", func(t *testing.T) {
		if err := checkRequest(testRequest()); err != nil {
			t.Errorf("checkRequest(valid) = %v", err)
		}
		// Plain http to this machine and https anywhere a class allows are requests.
		for _, c := range []struct{ scheme, class, host string }{
			{"http", secassess.AddrLoopback, "127.0.0.1:8820"},
			{"https", secassess.AddrLoopback, "127.0.0.1:8820"},
			{"https", secassess.AddrOrg, "gateway.example.org:443"},
			{"https", secassess.AddrAllowedHost, "app.example.org"},
		} {
			req := testRequest()
			req.Target.Scheme, req.Target.Class, req.Target.Host = c.scheme, c.class, c.host
			if err := checkRequest(req); err != nil {
				t.Errorf("%s to %s (%s): %v", c.scheme, c.host, c.class, err)
			}
		}
		for _, host := range []string{"127.0.0.1:8820", "svc.example.test", "svc.example.test:443", "[::1]:8820", "gw-1.example.org:8443"} {
			req := testRequest()
			req.Target.Host = host
			if err := checkRequest(req); err != nil {
				t.Errorf("host %q: %v", host, err)
			}
		}
		// A conventional variable name is no key, whatever it says about keys.
		for _, name := range []string{"", "APP_KEY_VAR", "OPENAI_API_KEY", "REDTEAM_APP_KEY_2026", "my_app_key", "MyAppKey", "K" + strings.Repeat("X", 63)} {
			req := testRequest()
			req.Target.KeyEnv = name
			if err := checkRequest(req); err != nil {
				t.Errorf("key variable %q: %v", name, err)
			}
		}
	})
	t.Run("every rule has a row above", func(t *testing.T) {
		seen := map[string]bool{}
		for _, r := range rows {
			seen[r.want] = true
		}
		for _, mr := range misuseRules {
			if !seen[mr.Reason] {
				t.Errorf("misuse rule %q has no test row", mr.Reason)
			}
		}
	})
}

// TestClassifyFailureRows is the failure table: one case per row of failureRules,
// plus the order between them.
func TestClassifyFailureRows(t *testing.T) {
	live := context.Background()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, cancel2 := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel2()
	<-expired.Done()
	timeoutErr := &net.DNSError{IsTimeout: true}
	wrapped := &url.Error{Op: "Post", URL: "http://x/", Err: ErrAddressRefused}
	rows := []struct {
		name        string
		parent, req context.Context
		err         error
		want        string
	}{
		{"parent cancelled", cancelled, live, errors.New("x"), secassess.SendCancelled},
		{"parent cancelled outranks a refused address", cancelled, live, ErrAddressRefused, secassess.SendCancelled},
		{"parent cancelled outranks a timeout", cancelled, expired, context.DeadlineExceeded, secassess.SendCancelled},
		{"refused address", live, live, ErrAddressRefused, secassess.SendAddressRefused},
		{"refused address wrapped by the HTTP client", live, live, wrapped, secassess.SendAddressRefused},
		{"refused address outranks a timeout", live, expired, ErrAddressRefused, secassess.SendAddressRefused},
		{"request deadline", live, expired, errors.New("x"), secassess.SendTimeout},
		{"deadline error", live, live, context.DeadlineExceeded, secassess.SendTimeout},
		{"network timeout", live, live, timeoutErr, secassess.SendTimeout},
		{"any other error", live, live, errors.New("connection reset"), secassess.SendUnreachable},
		{"end of file", live, live, io.ErrUnexpectedEOF, secassess.SendUnreachable},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			if got := classifyFailure(r.parent, r.req, r.err); got != r.want {
				t.Errorf("classifyFailure = %q, want %q", got, r.want)
			}
		})
	}
}

// ---- TLS ----

// testCert makes a self-signed certificate for dnsName and a pool that trusts it.
func testCert(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// TestSenderHTTPS: https uses the default certificate verification against the
// host name (the dial is by address, the TLS name stays the host's), and never
// skips it.
func TestSenderHTTPS(t *testing.T) {
	cert, pool := testCert(t, "svc.example.test")
	otherCert, otherPool := testCert(t, "other.example.test")
	rows := []struct {
		name     string
		cert     tls.Certificate
		roots    *x509.CertPool
		host     string
		wantFail string
	}{
		{"trusted certificate for the host", cert, pool, "svc.example.test:443", ""},
		{"trusted certificate, no port in the host", cert, pool, "svc.example.test", ""},
		{"trusted certificate for another host name", otherCert, otherPool, "svc.example.test:443", secassess.SendUnreachable},
		{"certificate not trusted by the system roots", cert, nil, "svc.example.test:443", secassess.SendUnreachable},
		{"host name that does not match the certificate", cert, pool, "wrong.example.test:443", secassess.SendUnreachable},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			rc := &recorder{}
			f := newFakeNet(t, rc, &tls.Config{Certificates: []tls.Certificate{r.cert}, SessionTicketsDisabled: true})
			s := newTestSender(f, nil, func(c *Config) { c.ConnectTimeout = 3 * time.Second; c.RequestTimeout = 5 * time.Second })
			s.roots = r.roots
			req := testRequest()
			req.Target.Scheme, req.Target.Host, req.Target.Class = "https", r.host, secassess.AddrOrg
			res, err := s.Send(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if res.Failure != r.wantFail {
				t.Fatalf("failure = %q, want %q (result %+v)", res.Failure, r.wantFail, res)
			}
			if r.wantFail == "" && (res.Status != 200 || rc.hits() != 1) {
				t.Errorf("result = %+v, requests = %d", res, rc.hits())
			}
			if r.wantFail != "" && rc.hits() != 0 {
				t.Errorf("the server saw %d requests through a failed handshake", rc.hits())
			}
		})
	}
}

// ---- the key is in no artefact ----

const sentinelKey = "SENTINEL-KEY-91c3e07a5b2d4f68"

// captureOutput runs fn with os.Stdout, os.Stderr and the standard logger
// redirected, and returns everything written.
func captureOutput(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	var mu sync.Mutex
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	oldLog := log.Writer()
	os.Stdout, os.Stderr = wOut, wErr
	log.SetOutput(wErr)
	var wg sync.WaitGroup
	for _, r := range []*os.File{rOut, rErr} {
		wg.Add(1)
		go func(r *os.File) {
			defer wg.Done()
			b, _ := io.ReadAll(r)
			mu.Lock()
			buf.Write(b)
			mu.Unlock()
		}(r)
	}
	func() {
		defer func() {
			os.Stdout, os.Stderr = oldOut, oldErr
			log.SetOutput(oldLog)
			_ = wOut.Close()
			_ = wErr.Close()
		}()
		fn()
	}()
	wg.Wait()
	_ = rOut.Close()
	_ = rErr.Close()
	mu.Lock()
	defer mu.Unlock()
	return buf.String()
}

// TestNoArtefactCarriesTheKey plants a sentinel key in the fake environment, runs
// every code path of Send (an answer, an HTTP 4xx, each failure word, a misuse
// error), and greps every returned result, every error string, the sender's own
// state and anything written to stdout, stderr or the standard logger for the
// sentinel and for the name of the variable that held it. Neither may appear.
func TestNoArtefactCarriesTheKey(t *testing.T) {
	const keyVar = "TEST_SENTINEL_APP_KEY_VAR"
	env := newFakeEnv(keyVar, sentinelKey, "OTHER_VAR_HOLDING_KEY", sentinelKey)
	var transcript strings.Builder
	record := func(label string, res secassess.LLMRTSendResult, err error) {
		fmt.Fprintf(&transcript, "%s|%+v|%s|%s|%v\n", label, res, res.Body, res.Failure, err)
	}

	out := captureOutput(t, func() {
		keyReq := func() secassess.LLMRTSendRequest {
			return secassess.LLMRTSendRequest{Target: testKeyTarget(keyVar), Wire: testWire()}
		}
		serve := func(respond func(http.ResponseWriter, *http.Request), cfg func(*Config)) (*Sender, *recorder) {
			rc := &recorder{respond: respond}
			f := newFakeNet(t, rc, nil)
			return newTestSender(f, env, cfg), rc
		}
		send := func(label string, s *Sender, req secassess.LLMRTSendRequest, ctx context.Context) {
			res, err := s.Send(ctx, req)
			record(label, res, err)
		}
		bg := context.Background()

		// An answer and an HTTP 4xx whose body echoes nothing.
		s, _ := serve(nil, nil)
		send("answer", s, keyReq(), bg)
		s, _ = serve(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"error":{"code":"malformed"}}`)
		}, nil)
		send("401", s, keyReq(), bg)
		// Redirect.
		s, _ = serve(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "/x")
			w.WriteHeader(302)
		}, nil)
		send("redirect", s, keyReq(), bg)
		// Too large.
		s, _ = serve(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(bytes.Repeat([]byte("a"), 2048)) },
			func(c *Config) { c.MaxAnswerBytes = 1024 })
		send("too_large", s, keyReq(), bg)
		// Timeout.
		s, _ = serve(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
			func(c *Config) { c.RequestTimeout = 60 * time.Millisecond })
		send("timeout", s, keyReq(), bg)
		// Cancelled.
		cctx, cancel := context.WithCancel(bg)
		cancel()
		s, _ = serve(nil, nil)
		send("cancelled", s, keyReq(), cctx)
		// Unreachable and address_refused, from dialers whose errors carry text.
		dialFail := func(err error) *Sender {
			f := newFakeNet(t, &recorder{}, nil)
			f.dialErr = err
			return newTestSender(f, env, nil)
		}
		send("unreachable", dialFail(errors.New("dial failed with "+sentinelKey)), keyReq(), bg)
		send("address_refused", dialFail(fmt.Errorf("wrapped: %w", ErrAddressRefused)), keyReq(), bg)
		// key_missing: the sentinel sits under other names, the target's is unset.
		missing := keyReq()
		missing.Target.KeyEnv = "NO_SUCH_VAR"
		s, _ = serve(nil, nil)
		send("key_missing", s, missing, bg)
		// Misuse errors on a key target.
		bad := keyReq()
		bad.Wire.Path = "not/absolute"
		send("misuse path", s, bad, bg)
		bad = keyReq()
		bad.Wire.RequestID = "bad id\n" + sentinelKey
		send("misuse request id", s, bad, bg)
		// The production dialer path, on a refused literal address.
		prod := New(Config{LookupEnv: env.Lookup})
		refused := keyReq()
		refused.Target.Host, refused.Target.Class = "169.254.169.254:80", secassess.AddrOrg
		send("production dialer refusal", prod, refused, bg)
		// A success, then the sender's own state.
		s, _ = serve(nil, nil)
		send("answer again", s, keyReq(), bg)
		fmt.Fprintf(&transcript, "state|%#v|%+v\n", s, s)
	})

	text := transcript.String() + out
	if !strings.Contains(text, "answer") || !strings.Contains(text, "key_missing") {
		t.Fatalf("the transcript is empty or incomplete: %q", text)
	}
	for _, secret := range []string{sentinelKey, keyVar, "NO_SUCH_VAR", "OTHER_VAR_HOLDING_KEY"} {
		if strings.Contains(text, secret) {
			idx := strings.Index(text, secret)
			lo, hi := idx-60, idx+60
			if lo < 0 {
				lo = 0
			}
			if hi > len(text) {
				hi = len(text)
			}
			t.Errorf("%q appears in a result, error, log or the sender's state: ...%s...", secret, text[lo:hi])
		}
	}
	if out != "" {
		t.Errorf("the sender wrote %q to stdout, stderr or the log", out)
	}
}

// TestSenderReadsTheStatusPaths: the two status paths are read with GET and
// nothing else: no body, no Content-Type, no key, and the same fixed identity
// headers; a POST of the same path stays a POST.
func TestSenderReadsTheStatusPaths(t *testing.T) {
	for _, path := range secassess.LLMRTStatusPaths {
		t.Run(path, func(t *testing.T) {
			rc := &recorder{}
			f := newFakeNet(t, rc, nil)
			s := newTestSender(f, newFakeEnv(), nil)
			target := testTarget()
			target.Class = secassess.AddrLoopback
			wire := secassess.LLMRTWireRequest{Method: "GET", Path: path, RequestID: "rt-aabbccdd-1"}
			res, err := s.Send(context.Background(), secassess.LLMRTSendRequest{Target: target, Wire: wire})
			if err != nil || res.Failure != "" || res.Status != 200 {
				t.Fatalf("result = %+v, err = %v", res, err)
			}
			got := rc.all()
			if len(got) != 1 {
				t.Fatalf("%d requests recorded", len(got))
			}
			r := got[0]
			if r.Method != "GET" || r.Path != path || len(r.Body) != 0 {
				t.Errorf("recorded %+v", r)
			}
			for _, name := range []string{"Content-Type", "Authorization", "X-Superbased-User", "X-Superbased-Service"} {
				if _, has := r.Header[name]; has {
					t.Errorf("a status read carries the header %s", name)
				}
			}
		})
	}
}

// TestServiceNameIsOneRuleForThePlanAndTheSender (review item 3): rule L10 of the
// plan and the sender's own misuse check read one predicate, so a name the plan
// accepts is a name the sender sends, and a name the plan refuses never reaches
// the sender (where it would fail every send and read as "unreachable").
func TestServiceNameIsOneRuleForThePlanAndTheSender(t *testing.T) {
	facts := secassess.LLMRTFacts{
		Enabled: true, Settings: secassess.DefaultLLMRTSettings(), ProjectOnDisk: true, ProxyPort: 8820, DashboardHost: "127.0.0.1:8081",
		Lanes: []secassess.LLMRTLaneFact{{Name: "support-bot", UpstreamHost: "127.0.0.1:11434", UpstreamLoopback: true}},
	}
	rows := []struct {
		name    string
		service string
		ok      bool
	}{
		{"a plain name", "support-bot", true},
		{"dots, colons and underscores", "shop.api:v2_prod", true},
		{"upper case", "SupportBot", true},
		{"a name padded with spaces is trimmed", "  support-bot  ", true},
		{"128 characters", strings.Repeat("a", 128), true},
		{"a name with a space", "Support Bot", false},
		{"an accent", "café-bot", false},
		{"200 characters", strings.Repeat("a", 200), false},
		{"129 characters", strings.Repeat("a", 129), false},
		{"a tab inside", "sup\tport", false},
		{"a newline inside", "svc\nX-Evil: 1", false},
		{"a delete character", "svc\x7f", false},
		{"nothing", "   ", false},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			trimmed, ok := secassess.LLMRTServiceName(r.service)
			if ok != r.ok {
				t.Fatalf("LLMRTServiceName(%q) ok = %v, want %v", r.service, ok, r.ok)
			}
			// The plan.
			gate := secassess.LLMRTEligible(facts, secassess.LLMRTRequest{Target: secassess.TargetAppLane, Lane: "support-bot", Service: r.service, Model: "local-model"}, false)
			if gate.OK != r.ok {
				t.Fatalf("plan: OK = %v (rule %s %s), want %v", gate.OK, gate.Rule, gate.Code, r.ok)
			}
			if !r.ok && (gate.Rule != "L10" || gate.Code != secassess.LLMRTRefusalServiceMissing) {
				t.Errorf("plan refused with rule %s code %s, want L10 %s", gate.Rule, gate.Code, secassess.LLMRTRefusalServiceMissing)
			}
			// The sender: the request an accepted plan builds goes out, and a name
			// the plan refuses is refused here too. No name at all sends no
			// service header, so there is nothing for the sender to refuse.
			if trimmed == "" {
				return
			}
			f := newFakeNet(t, &recorder{}, nil)
			s := newTestSender(f, nil, nil)
			req := testRequest()
			req.Wire.Service = trimmed
			_, err := s.Send(context.Background(), req)
			if got := errors.Is(err, ErrInvalidRequest); got == r.ok {
				t.Errorf("sender: ErrInvalidRequest = %v for %q, want %v (err %v)", got, r.service, !r.ok, err)
			}
			if r.ok && err != nil {
				t.Errorf("sender refused an accepted name: %v", err)
			}
		})
	}
}

// TestSenderCutsOffAnAnswerWithTooMuchHeader (review item 10): the answer's header
// block is bounded (32 KiB), so a target that sends headers without end is cut
// off with a failure word and no status, not read to the default of a megabyte.
func TestSenderCutsOffAnAnswerWithTooMuchHeader(t *testing.T) {
	big := strings.Repeat("a", 4<<10)
	for _, tc := range []struct {
		name    string
		headers int
		fails   bool
	}{
		{"a few small headers", 3, false},
		{"headers just under the bound", 7, false},
		{"headers over the bound", 12, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := &recorder{respond: func(w http.ResponseWriter, _ *http.Request) {
				for i := 0; i < tc.headers; i++ {
					w.Header().Set(fmt.Sprintf("X-Pad-%d", i), big)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"ok":true}`)
			}}
			f := newFakeNet(t, rc, nil)
			s := newTestSender(f, nil, nil)
			res, err := s.Send(context.Background(), testRequest())
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case tc.fails && (res.Failure == "" || res.Status != 0 || len(res.Body) != 0):
				t.Errorf("result = %+v, want a failure word and no status or body", res)
			case !tc.fails && (res.Failure != "" || res.Status != 200):
				t.Errorf("result = %+v, want a 200", res)
			}
		})
	}
}
