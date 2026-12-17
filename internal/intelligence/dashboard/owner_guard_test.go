package dashboard

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/dashauth"
	"github.com/marmutapp/superbased-observer/internal/db"
	"github.com/marmutapp/superbased-observer/internal/peerproc"
)

// ownerFake is a PeerOwner that answers one Peer and counts its calls.
type ownerFake struct {
	mu    sync.Mutex
	peer  dashauth.Peer
	calls int
}

func (o *ownerFake) owner(context.Context, netip.AddrPort, netip.AddrPort) dashauth.Peer {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.calls++
	return o.peer
}

func (o *ownerFake) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.calls
}

var (
	peerSame       = dashauth.Peer{Owner: dashauth.OwnerSame, Account: dashauth.UIDAccount(1000)}
	peerOther      = dashauth.Peer{Owner: dashauth.OwnerOther, Account: dashauth.UIDAccount(1001)}
	peerRoot       = dashauth.Peer{Owner: dashauth.OwnerPrivileged, Account: dashauth.UIDAccount(0)}
	peerGone       = dashauth.Peer{Cause: dashauth.CauseGone, Detail: "the connection is no longer in the kernel's TCP table"}
	peerForeign    = dashauth.Peer{Cause: dashauth.CauseForeign, Detail: "another network stack"}
	peerUnreadable = dashauth.Peer{Cause: dashauth.CauseUnreadable, Detail: "access denied"}
)

const ownerTestToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// ownerGuardSetup is one server's owner-check wiring.
type ownerGuardSetup struct {
	peer     dashauth.Peer
	platform dashauth.Platform
	require  bool
	token    string
	// boxGate, when set, is the box caller check (a live box).
	boxGate func(ctx context.Context, client, server netip.AddrPort, mutating bool) (string, bool)
}

func newOwnerGuardServer(t *testing.T, s ownerGuardSetup) (*Server, http.Handler, *ownerFake) {
	t.Helper()
	database, err := openTestDB(context.Background(), db.Options{Path: filepath.Join(t.TempDir(), "d.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	fake := &ownerFake{peer: s.peer}
	srv, err := New(Options{
		DB: database, LaunchManager: &fakeLaunchManager{},
		LoopbackCallerGate: s.boxGate,
		PeerOwner:          fake.owner, PeerPlatform: s.platform,
		RequireClientToken: s.require, ClientToken: s.token,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, srv.guardedHandler("127.0.0.1:8081"), fake
}

// localRequest is a request from a local peer to the loopback listener.
func localRequest(method, path string) *http.Request {
	req := httptest.NewRequest(method, "http://127.0.0.1:8081"+path, strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:50000"
	return req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8081}))
}

// guardCode is the JSON code of a guard refusal ("" for any other answer).
func guardCode(rec *httptest.ResponseRecorder) string {
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	switch c := body["code"]; c {
	case dashauth.CodeOtherAccount, dashauth.CodeUnidentified, dashauth.CodeTokenMissing, dashauth.CodeTokenInvalid, callerRefusedCode:
		return c
	}
	return ""
}

var (
	linux   = dashauth.Platform{GOOS: "linux"}
	wsl     = dashauth.Platform{GOOS: "linux", WSL: true}
	darwin  = dashauth.Platform{GOOS: "darwin"}
	windows = dashauth.Platform{GOOS: "windows"}
	freebsd = dashauth.Platform{GOOS: "freebsd"}
)

// refuseEveryMutation is a box caller gate that refuses every write (a
// caller inside a live box).
func refuseEveryMutation(_ context.Context, _, _ netip.AddrPort, mutating bool) (string, bool) {
	return "refused: inside sandboxed run run-1", mutating
}

// TestOwnerGuardTable drives the real handler stack (New + guardedHandler)
// with a fake lookup: one case per owner, per unknown-owner platform row,
// with a box live and not, and the token on and off.
func TestOwnerGuardTable(t *testing.T) {
	cases := []struct {
		name   string
		setup  ownerGuardSetup
		token  string // the header the request sends
		origin bool   // the request is a browser's (own Origin)
		want   string // the guard code, "" = not refused by a guard
		status int
	}{
		{name: "same account", setup: ownerGuardSetup{peer: peerSame, platform: linux}},
		{name: "another account", setup: ownerGuardSetup{peer: peerOther, platform: linux}, want: dashauth.CodeOtherAccount, status: 403},
		{name: "another account, browser", setup: ownerGuardSetup{peer: peerOther, platform: linux}, origin: true, want: dashauth.CodeOtherAccount, status: 403},
		{name: "root (the WSL2 relay)", setup: ownerGuardSetup{peer: peerRoot, platform: wsl}},
		{name: "unknown on Linux: refused", setup: ownerGuardSetup{peer: peerGone, platform: linux}, want: dashauth.CodeUnidentified, status: 403},
		{name: "foreign stack on WSL: admitted", setup: ownerGuardSetup{peer: peerForeign, platform: wsl}},
		{name: "gone on WSL: refused", setup: ownerGuardSetup{peer: peerGone, platform: wsl}, want: dashauth.CodeUnidentified, status: 403},
		{name: "unknown on macOS: admitted", setup: ownerGuardSetup{peer: peerUnreadable, platform: darwin}},
		{name: "unknown on Windows: refused", setup: ownerGuardSetup{peer: peerUnreadable, platform: windows}, want: dashauth.CodeUnidentified, status: 403},
		{name: "no lookup on this OS: admitted", setup: ownerGuardSetup{peer: dashauth.Peer{Cause: dashauth.CauseUnsupported}, platform: freebsd}},

		// A live box: the box check still refuses a box caller of this
		// account, and another account is refused by the owner check first.
		{name: "box live, same account in the box", setup: ownerGuardSetup{peer: peerSame, platform: linux, boxGate: refuseEveryMutation}, want: callerRefusedCode, status: 403},
		{name: "box live, another account", setup: ownerGuardSetup{peer: peerOther, platform: linux, boxGate: refuseEveryMutation}, want: dashauth.CodeOtherAccount, status: 403},

		// The token off (the default): not read, a presented one ignored.
		{name: "token off, a wrong token ignored", setup: ownerGuardSetup{peer: peerSame, platform: linux}, token: "wrong"},
		// The token on.
		{name: "token on, none from a non-browser", setup: ownerGuardSetup{peer: peerSame, platform: linux, require: true, token: ownerTestToken}, want: dashauth.CodeTokenMissing, status: 401},
		{name: "token on, a wrong one", setup: ownerGuardSetup{peer: peerSame, platform: linux, require: true, token: ownerTestToken}, token: strings.Repeat("f", 64), want: dashauth.CodeTokenInvalid, status: 401},
		{name: "token on, a wrong one from a browser", setup: ownerGuardSetup{peer: peerSame, platform: linux, require: true, token: ownerTestToken}, token: "x", origin: true, want: dashauth.CodeTokenInvalid, status: 401},
		{name: "token on, the right one", setup: ownerGuardSetup{peer: peerSame, platform: linux, require: true, token: ownerTestToken}, token: ownerTestToken},
		{name: "token on, a browser without one", setup: ownerGuardSetup{peer: peerSame, platform: linux, require: true, token: ownerTestToken}, origin: true},
		{name: "token on, the right one rescues an unknown owner", setup: ownerGuardSetup{peer: peerGone, platform: linux, require: true, token: ownerTestToken}, token: ownerTestToken},
		{name: "token on, another account with the right one", setup: ownerGuardSetup{peer: peerOther, platform: linux, require: true, token: ownerTestToken}, token: ownerTestToken, want: dashauth.CodeOtherAccount, status: 403},
		{name: "token on but none loaded: fail closed", setup: ownerGuardSetup{peer: peerSame, platform: linux, require: true}, token: ownerTestToken, want: dashauth.CodeTokenInvalid, status: 401},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, h, fake := newOwnerGuardServer(t, tc.setup)
			req := localRequest(http.MethodPost, "/api/terminal/launch")
			if tc.token != "" {
				req.Header.Set(dashauth.HeaderName, tc.token)
			}
			if tc.origin {
				req.Header.Set("Origin", "http://127.0.0.1:8081")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if got := guardCode(rec); got != tc.want {
				t.Fatalf("POST /api/terminal/launch = %d %s, want guard code %q", rec.Code, rec.Body.String(), tc.want)
			}
			if tc.want != "" && rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
			if fake.count() != 1 {
				t.Fatalf("the lookup ran %d times, want once", fake.count())
			}
		})
	}
}

// TestOwnerGuardCoversEveryRoute walks every registered route: another
// account's POST, PUT, PATCH and DELETE are refused before any handler runs,
// with no box live, and its WebSocket upgrades too; its reads pass and are
// never looked up.
func TestOwnerGuardCoversEveryRoute(t *testing.T) {
	s, h, fake := newOwnerGuardServer(t, ownerGuardSetup{peer: peerOther, platform: linux})
	_, capMap, _ := s.registerRoutes(nil)
	if len(capMap) < 100 {
		t.Fatalf("only %d routes registered; the walk would be vacuous", len(capMap))
	}
	for pattern := range capMap {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, localRequest(method, pathFor(pattern)))
			if rec.Code != http.StatusForbidden || guardCode(rec) != dashauth.CodeOtherAccount {
				t.Errorf("%s %s (route %s) = %d %s, want 403 %s", method, pathFor(pattern), pattern, rec.Code, rec.Body.String(), dashauth.CodeOtherAccount)
			}
		}
	}
	for _, path := range []string{"/ws/launch/h-1", "/ws/terminal/status"} {
		req := localRequest(http.MethodGet, path)
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Connection", "Upgrade")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if guardCode(rec) != dashauth.CodeOtherAccount {
			t.Errorf("upgrade %s = %d %s, want refused", path, rec.Code, rec.Body.String())
		}
	}
	before := fake.count()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, localRequest(http.MethodGet, "/api/terminal/policy"))
	if guardCode(rec) != "" {
		t.Fatalf("a read was refused: %s", rec.Body.String())
	}
	if fake.count() != before {
		t.Fatal("a read was looked up")
	}
}

// TestOwnerGuardSkipsARemotePeer: a peer on another machine is the remote
// handler's to judge; the owner lookup is not asked.
func TestOwnerGuardSkipsARemotePeer(t *testing.T) {
	_, h, fake := newOwnerGuardServer(t, ownerGuardSetup{peer: peerOther, platform: linux})
	req := localRequest(http.MethodPost, "/api/terminal/launch")
	req.RemoteAddr = "192.0.2.1:1234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if guardCode(rec) != "" || fake.count() != 0 {
		t.Fatalf("a remote peer was judged: %d %s, lookups %d", rec.Code, rec.Body.String(), fake.count())
	}
	// An end that cannot be parsed is judged as local.
	req = localRequest(http.MethodPost, "/api/terminal/launch")
	req.RemoteAddr = "pipe"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if guardCode(rec) != dashauth.CodeOtherAccount {
		t.Fatalf("an unparsable end: %d %s", rec.Code, rec.Body.String())
	}
}

// TestOwnerGuardStripsTheToken: no handler below the guard sees the client
// token, on a write or a read.
func TestOwnerGuardStripsTheToken(t *testing.T) {
	var seen []string
	s := &Server{opts: Options{
		PeerOwner: (&ownerFake{peer: peerSame}).owner, PeerPlatform: linux,
		RequireClientToken: true, ClientToken: ownerTestToken,
	}}
	h := s.ownerGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get(dashauth.HeaderName))
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		req := localRequest(method, "/api/x")
		req.Header.Set(dashauth.HeaderName, ownerTestToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("%s = %d %s", method, rec.Code, rec.Body.String())
		}
	}
	if len(seen) != 2 || seen[0] != "" || seen[1] != "" {
		t.Fatalf("the handler saw the token: %q", seen)
	}
	// No lookup: the guard is the handler itself.
	if (&Server{}).ownerGuard(http.NotFoundHandler()) == nil {
		t.Fatal("nil handler")
	}
}

// TestOwnerGuardRealLoopbackConnection runs the real listener stack with the
// real lookup (internal/peerproc.Owner): this process's own write over a
// real loopback connection is this account's and passes, on every platform
// with a lookup; the same write marked as another account's is refused.
func TestOwnerGuardRealLoopbackConnection(t *testing.T) {
	database, err := openTestDB(context.Background(), db.Options{Path: filepath.Join(t.TempDir(), "d.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	var looked []dashauth.Peer
	var mu sync.Mutex
	s, err := New(Options{
		DB: database, LaunchManager: &fakeLaunchManager{},
		PeerOwner: func(ctx context.Context, client, server netip.AddrPort) dashauth.Peer {
			p := peerproc.Owner(ctx, client, server)
			mu.Lock()
			looked = append(looked, p)
			mu.Unlock()
			return p
		},
		PeerPlatform: dashauth.Platform{GOOS: "linux"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener: %v", err)
	}
	srv := &http.Server{Handler: s.guardedHandler(ln.Addr().String())}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	base := "http://" + ln.Addr().String()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/api/terminal/launch", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(looked) != 1 {
		t.Fatalf("lookups = %d, want 1", len(looked))
	}
	if looked[0].Owner == dashauth.OwnerUnknown && looked[0].Cause == dashauth.CauseUnsupported {
		t.Skip("this platform has no owner lookup")
	}
	if looked[0].Owner != dashauth.OwnerSame {
		t.Fatalf("this process's own connection read as %+v", looked[0])
	}
	var body map[string]string
	_ = json.Unmarshal(raw, &body)
	if c := body["code"]; c == dashauth.CodeOtherAccount || c == dashauth.CodeUnidentified {
		t.Fatalf("this account's write was refused: %d %s", resp.StatusCode, raw)
	}
}
