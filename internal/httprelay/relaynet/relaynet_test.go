package relaynet

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/httprelay"
	"github.com/marmutapp/superbased-observer/internal/netguard"
)

// relayMux is the mock third party: an answer, a redirect, an oversize body
// (declared and chunked), an error status, a slow answer and an echo of what
// arrived.
func relayMux(hits *atomic.Int64, block chan struct{}) *http.ServeMux {
	big := strings.Repeat("x", 4096)
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "/ok", http.StatusFound)
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(big))
	})
	mux.HandleFunc("/big-chunked", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fl := w.(http.Flusher)
		for i := 0; i < len(big); i += 512 {
			_, _ = w.Write([]byte(big[i : i+512]))
			fl.Flush()
		}
	})
	mux.HandleFunc("/fail", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.Error(w, `{"error":"vendor says no"}`, http.StatusServiceUnavailable)
	})
	mux.HandleFunc("/slow", func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
		<-block
	})
	return mux
}

// loopback returns single-org options that admit the test server: a policy
// admitting 127.0.0.1/32 and the server's own certificate pool.
func loopback(srv *httptest.Server) Options {
	p := netguard.Policy{AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	return Options{Policy: &p, RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
}

// TestRelayNetRefusesRedirectPrivateOversizeTimeout: scope 5 (F-15), on the
// shared-server dialer and the single-org one.
func TestRelayNetRefusesRedirectPrivateOversizeTimeout(t *testing.T) {
	var hits atomic.Int64
	block := make(chan struct{})
	srv := httptest.NewTLSServer(relayMux(&hits, block))
	defer srv.Close()
	defer close(block)
	ctx := context.Background()

	// Shared server: the loopback test server and the metadata address are
	// refused by the dialer, before anything is sent; the root pool is the
	// test server's, so only the address can refuse it.
	sharedOpts := loopback(srv)
	sharedOpts.Shared = true
	shared := New(sharedOpts)
	for _, u := range []string{srv.URL + "/ok", "https://169.254.169.254/latest/meta-data", "https://10.0.0.1/x"} {
		res, err := shared.Do(ctx, Request{Method: http.MethodGet, URL: u, ConnectTimeout: 500 * time.Millisecond})
		if !errors.Is(err, ErrRefused) || !errors.Is(err, netguard.ErrRefused) || res.Outcome != httprelay.OutcomeRefusedBeforeSend {
			t.Fatalf("shared %s: outcome %s err %v, want refused before send", u, res.Outcome, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("the shared dialer reached the server %d times", hits.Load())
	}

	// Single-org with the test server admitted.
	c := New(loopback(srv))
	res, err := c.Do(ctx, Request{Method: http.MethodGet, URL: srv.URL + "/ok"})
	if err != nil || res.Status != 200 || string(res.Body) != `{"ok":true}` || res.Outcome != httprelay.OutcomeSent {
		t.Fatalf("ok: %+v %v", res, err)
	}
	// An error status is a sent call, relayed as is.
	res, err = c.Do(ctx, Request{Method: http.MethodPost, URL: srv.URL + "/fail", Body: []byte(`{}`)})
	if err != nil || res.Status != http.StatusServiceUnavailable || res.Outcome != httprelay.OutcomeSent {
		t.Fatalf("fail: %+v %v", res, err)
	}
	// A redirect is refused after the request was sent, and not followed.
	before := hits.Load()
	res, err = c.Do(ctx, Request{Method: http.MethodGet, URL: srv.URL + "/redirect"})
	if !errors.Is(err, ErrRefused) || res.Outcome != httprelay.OutcomeRedirectRefused {
		t.Fatalf("redirect: outcome %s err %v", res.Outcome, err)
	}
	if hits.Load() != before+1 {
		t.Fatalf("the redirect was followed: %d hits", hits.Load()-before)
	}
	// Oversize, declared or chunked.
	for _, p := range []string{"/big", "/big-chunked"} {
		res, err = c.Do(ctx, Request{Method: http.MethodGet, URL: srv.URL + p, MaxResponseBytes: 1024})
		if !errors.Is(err, ErrResponseTooLarge) || res.Outcome != httprelay.OutcomeResponseTooLarge || res.Body != nil {
			t.Fatalf("%s: outcome %s err %v body %d", p, res.Outcome, err, len(res.Body))
		}
	}
	// The total timeout cuts a sent call.
	start := time.Now()
	res, err = c.Do(ctx, Request{Method: http.MethodGet, URL: srv.URL + "/slow", Timeout: 200 * time.Millisecond})
	if !errors.Is(err, ErrTimeout) || res.Outcome != httprelay.OutcomeTimeoutAfterSend || time.Since(start) > 3*time.Second {
		t.Fatalf("slow: outcome %s err %v after %s", res.Outcome, err, time.Since(start))
	}
	// A caller that goes away after the request was sent.
	cctx, cancel := context.WithCancel(ctx)
	go func() { time.Sleep(150 * time.Millisecond); cancel() }()
	res, err = c.Do(cctx, Request{Method: http.MethodGet, URL: srv.URL + "/slow"})
	if !errors.Is(err, ErrClientGone) || res.Outcome != httprelay.OutcomeClientGoneAfterSend {
		t.Fatalf("client gone: outcome %s err %v", res.Outcome, err)
	}
	// Only https leaves.
	plain := httptest.NewServer(relayMux(&hits, block))
	defer plain.Close()
	before = hits.Load()
	res, err = c.Do(ctx, Request{Method: http.MethodGet, URL: plain.URL + "/ok"})
	if !errors.Is(err, ErrRefused) || res.Outcome != httprelay.OutcomeRefusedBeforeSend || hits.Load() != before {
		t.Fatalf("http URL: outcome %s err %v", res.Outcome, err)
	}
	// No error text carries the request's query.
	res, err = shared.Do(ctx, Request{Method: http.MethodGet, URL: srv.URL + "/ok?secret_param=s3cr3t"})
	if err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("error text carries the URL: %v", err)
	}
	_ = res
}

// TestRelayNetConnectTimeout: a connection attempt that never completes is
// cut at the call's connect timeout, before anything was sent.
func TestRelayNetConnectTimeout(t *testing.T) {
	o := Options{dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	c := New(o)
	start := time.Now()
	res, err := c.Do(context.Background(), Request{
		Method: http.MethodGet, URL: "https://api.example.com/x",
		ConnectTimeout: 150 * time.Millisecond, Timeout: 10 * time.Second,
	})
	if !errors.Is(err, ErrTimeout) || res.Outcome != httprelay.OutcomeRefusedBeforeSend {
		t.Fatalf("connect timeout: outcome %s err %v", res.Outcome, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("the connect timeout did not bound the dial: %s", d)
	}
}

// TestRelayNetFailureRules: one case per failureRules row.
func TestRelayNetFailureRules(t *testing.T) {
	live := context.Background()
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	refused := netguard.ErrRefused
	cases := []struct {
		name    string
		caller  context.Context
		err     error
		sent    bool
		outcome httprelay.Outcome
		typed   error
	}{
		{"refused_before_send", live, refused, false, httprelay.OutcomeRefusedBeforeSend, ErrRefused},
		{"redirect_refused", live, refused, true, httprelay.OutcomeRedirectRefused, ErrRefused},
		{"client_gone_before_send", gone, context.Canceled, false, httprelay.OutcomeRefusedBeforeSend, ErrClientGone},
		{"client_gone_after_send", gone, context.Canceled, true, httprelay.OutcomeClientGoneAfterSend, ErrClientGone},
		{"timeout_before_send", live, context.DeadlineExceeded, false, httprelay.OutcomeRefusedBeforeSend, ErrTimeout},
		{"timeout_after_send", live, context.DeadlineExceeded, true, httprelay.OutcomeTimeoutAfterSend, ErrTimeout},
		{"unavailable_before_send", live, errors.New("connection refused"), false, httprelay.OutcomeRefusedBeforeSend, ErrUnavailable},
		{"error_after_send", live, errors.New("connection reset"), true, httprelay.OutcomeErrorAfterSend, ErrUnavailable},
	}
	if len(cases) != len(failureRules) {
		t.Fatalf("%d cases for %d rules", len(cases), len(failureRules))
	}
	for i, tc := range cases {
		if r := matchFailure(tc.caller, tc.err, tc.sent); r.name != tc.name || r.name != failureRules[i].name {
			t.Errorf("%s: matched %s", tc.name, r.name)
		}
		if got := outcomeOf(tc.caller, tc.err, tc.sent); got != tc.outcome {
			t.Errorf("%s: outcome %s, want %s", tc.name, got, tc.outcome)
		}
		if err := classify(tc.caller, tc.err, tc.sent); !errors.Is(err, tc.typed) {
			t.Errorf("%s: err %v, want %v", tc.name, err, tc.typed)
		}
	}
}
