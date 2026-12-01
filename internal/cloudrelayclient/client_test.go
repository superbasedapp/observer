package cloudrelayclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

type stubSigner struct{ err error }

func (s stubSigner) SignRequest(req *http.Request, _ []byte) error {
	if s.err != nil {
		return s.err
	}
	req.Header.Set("Authorization", "Bearer device")
	return nil
}

func TestNewRefusesUnsafeBases(t *testing.T) {
	for _, base := range []string{"", "ftp://x", "http://cloud.example.com", "https://u:p@cloud.example.com"} {
		if _, err := New(base, stubSigner{}, Options{}); err == nil {
			t.Errorf("New(%q) accepted", base)
		}
	}
	if _, err := New("https://cloud.example.com", nil, Options{}); err == nil {
		t.Error("nil signer accepted")
	}
}

func TestSignerFailureSendsNothing(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	c, _ := New(srv.URL, stubSigner{err: errors.New("signed out")}, Options{})
	if _, err := c.Pull(context.Background(), "0123456789abcdef", 5); err == nil {
		t.Fatal("pull without a signature succeeded")
	}
	if hits.Load() != 0 {
		t.Fatal("an unsigned request left the node")
	}
}

func TestNoRedirectAndTypedRefusal(t *testing.T) {
	var followed atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Add(1) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/relay/pull" {
			http.Redirect(w, r, other.URL, http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"unauthorized","error":"invalid or expired token"}`))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, stubSigner{}, Options{})
	if _, err := c.Pull(context.Background(), "0123456789abcdef", 5); err == nil {
		t.Fatal("a redirect counted as success")
	}
	if followed.Load() != 0 {
		t.Fatal("followed a redirect with the device credential")
	}
	_, err := c.Status(context.Background())
	var api *APIError
	if !errors.As(err, &api) || !api.TokenRejected("unauthorized") {
		t.Fatalf("err = %v", err)
	}
}

// TestPullAndAckNameTheKey (finding D1): pull and ack carry the node's key id,
// refuse without one, and a 409 relay_registered_elsewhere is recognised.
func TestPullAndAckNameTheKey(t *testing.T) {
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		bodies = append(bodies, b)
		if b["key_id"] != "0123456789abcdef" {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"code":"relay_registered_elsewhere","error":"another key"}`))
			return
		}
		_, _ = w.Write([]byte(`{"frames":[],"deleted":1}`))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, stubSigner{}, Options{})
	if _, err := c.Pull(context.Background(), "0123456789abcdef", 5); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Ack(context.Background(), "0123456789abcdef", []string{"f"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Pull(context.Background(), "fedcba9876543210", 5); !RegisteredElsewhere(err) {
		t.Fatalf("409: %v", err)
	}
	n := len(bodies)
	if _, err := c.Pull(context.Background(), "", 5); err == nil {
		t.Fatal("pull without a key id")
	}
	if _, err := c.Ack(context.Background(), "nope", []string{"f"}); err == nil {
		t.Fatal("ack without a key id")
	}
	if len(bodies) != n {
		t.Fatal("a request left without a key id")
	}
}
