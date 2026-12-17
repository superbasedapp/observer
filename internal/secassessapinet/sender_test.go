package secassessapinet

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassessapi"
)

const testToken = "tok-ABCDEF0123456789-test"

func baseOf(t *testing.T, ts *httptest.Server) secassessapi.Base {
	t.Helper()
	b, ref := secassessapi.ParseBase(ts.URL)
	if ref != nil {
		t.Fatalf("base: %v", ref.Words)
	}
	return b
}

func creds(slot string) (Cred, bool) {
	if slot == "a" {
		return Cred{Header: "Authorization", Value: "Bearer " + testToken, Token: testToken}, true
	}
	return Cred{}, false
}

// TestSenderHidesTheTokenAndFollowsNoRedirect: a server that echoes the token in
// the body and a header, and redirects off the machine, leaves the token out of
// the answer and is not followed.
func TestSenderHidesTheTokenAndFollowsNoRedirect(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			w.Header().Set("X-Seen", r.Header.Get("Authorization"))
			_, _ = io.WriteString(w, `{"you":"`+r.Header.Get("Authorization")+`"}`)
		case "/away":
			http.Redirect(w, r, "http://example.invalid/x", http.StatusFound)
		}
	}))
	defer ts.Close()
	s := New(baseOf(t, ts), Config{Credential: creds, Timeout: 2 * time.Second})
	defer s.Close()
	ans := s.Send(context.Background(), secassessapi.Request{Account: "a", Method: "GET", Path: "/echo"})
	if ans.Status != 200 || ans.Failure != "" {
		t.Fatalf("echo: %+v", ans)
	}
	all := ans.Body
	for _, h := range append(ans.Headers, ans.ReqHeaders...) {
		all += h.N + h.V
	}
	if strings.Contains(all, testToken) {
		t.Fatalf("the token is in the answer: %s", all)
	}
	if !strings.Contains(ans.Body, hidden) {
		t.Fatalf("the echoed token was not replaced: %s", ans.Body)
	}
	red := s.Send(context.Background(), secassessapi.Request{Method: "GET", Path: "/away"})
	if red.Status != 302 {
		t.Fatalf("the redirect was followed or failed: %+v", red)
	}
}

// TestSenderRefusesWhatIsNotLoopback: a name that resolves off the machine, an
// absolute URL and a method that is not an HTTP method never leave.
func TestSenderRefusesWhatIsNotLoopback(t *testing.T) {
	b := secassessapi.Base{Origin: "http://localhost:9", Host: "localhost", Port: 9}
	s := New(b, Config{LookupIP: func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("10.0.0.1")}, nil
	}})
	if a := s.Send(context.Background(), secassessapi.Request{Method: "GET", Path: "/x"}); a.Failure != secassessapi.FailBadRequest {
		t.Fatalf("a name with a non-loopback address was sent to: %+v", a)
	}
	ts := httptest.NewServer(http.NotFoundHandler())
	defer ts.Close()
	s2 := New(baseOf(t, ts), Config{})
	for _, p := range []string{"http://example.com/", "//example.com/x", "/a b", "x"} {
		if a := s2.Send(context.Background(), secassessapi.Request{Method: "GET", Path: p}); a.Failure != secassessapi.FailBadRequest {
			t.Errorf("path %q: %+v", p, a)
		}
	}
	if a := s2.Send(context.Background(), secassessapi.Request{Method: "CONNECT", Path: "/x"}); a.Failure != secassessapi.FailBadRequest {
		t.Errorf("method: %+v", a)
	}
	// Nothing listens on a closed port: unreachable, not a panic.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	s3 := New(secassessapi.Base{Origin: "http://127.0.0.1:" + strconv.Itoa(port), Host: "127.0.0.1", Port: port}, Config{Timeout: time.Second})
	if a := s3.Send(context.Background(), secassessapi.Request{Method: "GET", Path: "/x"}); a.Failure != secassessapi.FailUnreachable {
		t.Errorf("closed port: %+v", a)
	}
}
