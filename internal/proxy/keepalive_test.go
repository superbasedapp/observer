package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"testing"
	"time"
)

// keepalive_test.go pins lead review FIX 2 of L-495: once a restart gave
// the proxy's port to a new daemon, a client on a kept-alive connection must
// not keep reaching this one, and its draining 503, for the whole drain.

// TestEndKeepAlivesSendsClientsToANewConnection: EndKeepAlives closes the
// idle kept-alive connection, so the client's next request opens a new one;
// and the draining refusal then carries Connection: close.
func TestEndKeepAlivesSendsClientsToANewConnection(t *testing.T) {
	gate := &fakeGate{}
	p, err := New(Options{
		AnthropicUpstream: "http://127.0.0.1:1",
		OpenAIUpstream:    "http://127.0.0.1:1",
		Sink:              &fakeSink{},
		DrainGate:         gate,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- p.Serve(ctx, ln, ln.Addr().String()) }()
	defer func() {
		cancel()
		<-served
	}()

	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	try := func(path string) (*http.Response, bool, error) {
		var reused bool
		trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodPost, url+path, nil)
		if err != nil {
			return nil, false, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, reused, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp, reused, nil
	}
	post := func(path string) (*http.Response, bool) {
		t.Helper()
		resp, reused, err := try(path)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp, reused
	}

	// Before the hand-over: the drain refuses on a kept-alive connection
	// (the in-place update's drain, which no other daemon serves).
	gate.setDraining(true)
	post("/v1/messages")
	resp, reused := post("/v1/messages")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("draining status = %d, want 503", resp.StatusCode)
	}
	if !reused {
		t.Fatal("the baseline client did not keep its connection alive; the test proves nothing")
	}
	if resp.Close || resp.Header.Get("Connection") == "close" {
		t.Fatal("a drain no other daemon serves closed the connection")
	}

	// The hand-over: keep-alives end, and the idle connection closes. A
	// POST the client sends on it in the very moment it closes fails with a
	// connection error (ordinary keep-alive behaviour), which the provider
	// SDKs retry on a new connection; the retry here stands for that.
	p.EndKeepAlives()
	deadline := time.Now().Add(2 * time.Second)
	for {
		var err error
		resp, reused, err = try("/v1/messages")
		if err == nil && !reused {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after EndKeepAlives the client still reached the old daemon on its kept-alive connection (reused=%v, err=%v)", reused, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if resp.StatusCode != http.StatusServiceUnavailable || !resp.Close {
		t.Fatalf("draining refusal after the hand-over: status %d, Close=%v; want 503 with Connection: close", resp.StatusCode, resp.Close)
	}
	// And every later request opens a new connection too.
	if _, reused = post("/v1/messages"); reused {
		t.Fatal("a later request reused a connection after EndKeepAlives")
	}
}

// TestDrainRefusalClosesOnlyWhenAsked: the header is the refusal's own, so
// a server this proxy does not track (a test server, the standalone `observer
// proxy start`) still sends the client to a new connection after the
// hand-over.
func TestDrainRefusalClosesOnlyWhenAsked(t *testing.T) {
	for _, closeConn := range []bool{false, true} {
		rec := httptest.NewRecorder()
		writeDrainRefusal(rec, "", 3, closeConn)
		if got := rec.Header().Get("Connection") == "close"; got != closeConn {
			t.Fatalf("closeConn=%v: Connection: close present = %v", closeConn, got)
		}
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "3" {
			t.Fatalf("closeConn=%v: status %d Retry-After %q", closeConn, rec.Code, rec.Header().Get("Retry-After"))
		}
	}
}
