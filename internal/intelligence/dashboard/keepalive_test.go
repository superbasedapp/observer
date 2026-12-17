package dashboard

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"testing"
	"time"
)

// TestEndKeepAlivesSendsClientsToANewConnection pins lead review FIX 3 of
// L-495: once a restart gave the dashboard's port to a new daemon, a client
// that kept its connection to this one (the browser's overlay, `observer
// restart` waiting for the new daemon) opens a new connection for its next
// request, which reaches the new daemon, instead of asking this one until
// it exits.
func TestEndKeepAlivesSendsClientsToANewConnection(t *testing.T) {
	s, _ := newTestServer(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- s.ServeListener(ctx, addr, ln) }()
	defer func() {
		cancel()
		<-served
	}()

	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	get := func() (*http.Response, bool, error) {
		var reused bool
		trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, "http://"+addr+"/api/health/failures", nil)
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

	if _, _, err := get(); err != nil {
		t.Fatal(err)
	}
	resp, reused, err := get()
	if err != nil {
		t.Fatal(err)
	}
	if !reused || resp.Close {
		t.Fatalf("baseline: reused=%v Close=%v; the client must keep its connection before the hand-over", reused, resp.Close)
	}

	s.EndKeepAlives()
	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, reused, err = get()
		if err == nil && !reused {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after EndKeepAlives the client still reached this dashboard on its kept connection (reused=%v, err=%v)", reused, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !resp.Close {
		t.Fatal("a response after EndKeepAlives did not close its connection")
	}
	if _, reused, err = get(); err != nil || reused {
		t.Fatalf("a later request reused a connection (reused=%v, err=%v)", reused, err)
	}
}
