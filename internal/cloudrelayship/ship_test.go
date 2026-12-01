package cloudrelayship

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
	"github.com/marmutapp/superbased-observer/internal/cloudsession"
)

const batch = `{"sessions":[{"id":"cc-1","project_root":"/home/me/private-repo"}]}`

var testMAC = func() cloudrelay.SenderMAC {
	m, err := cloudrelay.GenerateSenderMAC(nil)
	if err != nil {
		panic(err)
	}
	return m
}()

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(zr)
	return out
}

func TestShipSealsInTheVM(t *testing.T) {
	k, _ := cloudrelay.GenerateKey(nil)
	var got []byte
	var auth, keyHdr, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		auth, keyHdr, path = r.Header.Get("Authorization"), r.Header.Get(cloudrelay.HeaderKeyID), r.URL.Path
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	s, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Ship(context.Background(), srv.URL, k.PublicKey(), testMAC.String(), []byte(batch)); err != nil {
		t.Fatal(err)
	}
	if path != cloudrelay.PutPath || keyHdr != k.KeyID() {
		t.Fatalf("path %q key %q", path, keyHdr)
	}
	if auth != "" {
		t.Fatal("an Authorization header was sent without a token: the network secret supplies it")
	}
	if bytes.Contains(got, []byte("private-repo")) || bytes.Contains(got, []byte("sessions")) {
		t.Fatal("plaintext left the VM")
	}
	pt, err := cloudrelay.Open(k, testMAC, got)
	if err != nil {
		t.Fatal(err)
	}
	if string(gunzip(t, pt.Batch)) != batch {
		t.Fatal("round trip")
	}

	// An already gzipped body is sealed as is.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(batch))
	_ = zw.Close()
	if err := s.Ship(context.Background(), srv.URL, k.PublicKey(), testMAC.String(), gz.Bytes()); err != nil {
		t.Fatal(err)
	}
	pt, _ = cloudrelay.Open(k, testMAC, got)
	if !bytes.Equal(pt.Batch, gz.Bytes()) {
		t.Fatal("double gzip")
	}
}

func TestShipTokenFallbackOnlyInHeader(t *testing.T) {
	k, _ := cloudrelay.GenerateKey(nil)
	tok, _ := cloudrelay.NewToken(nil)
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"relay_token_revoked","error":"gone"}`))
	}))
	defer srv.Close()
	s, err := New(Options{Token: tok})
	if err != nil {
		t.Fatal(err)
	}
	err = s.Ship(context.Background(), srv.URL, k.PublicKey(), testMAC.String(), []byte(batch))
	var se *ShipError
	if !errors.As(err, &se) || se.Status != 401 || se.Code != "relay_token_revoked" || se.Retryable {
		t.Fatalf("err = %#v", err)
	}
	if auth != "Bearer "+tok {
		t.Fatal("token not sent as a bearer")
	}
	if strings.Contains(err.Error(), tok) {
		t.Fatal("the token is in the error")
	}
	if _, err := New(Options{Token: "sbocs_nottherelay"}); err == nil {
		t.Fatal("a ship token was accepted as a relay token")
	}
}

func TestShipSendsNothingWithoutAValidKeyOrURL(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	k, _ := cloudrelay.GenerateKey(nil)
	s, _ := New(Options{})
	for _, c := range []struct{ url, key, mac string }{
		{srv.URL, "", testMAC.String()},
		{srv.URL, "not-a-key", testMAC.String()},
		{srv.URL, k.MarshalPrivate(), testMAC.String()},
		{"http://relay.example.com", k.PublicKey(), testMAC.String()}, // plain http off loopback
		{"https://user:pw@relay.example.com", k.PublicKey(), testMAC.String()},
		{"https://relay.example.com/some/path", k.PublicKey(), testMAC.String()},
		// Finding D3: no sender MAC secret, or a malformed one, sends nothing.
		{srv.URL, k.PublicKey(), ""},
		{srv.URL, k.PublicKey(), "sbormac1_short"},
		{srv.URL, k.PublicKey(), k.PublicKey()},
	} {
		if err := s.Ship(context.Background(), c.url, c.key, c.mac, []byte(batch)); err == nil {
			t.Errorf("Ship(%q, %q) succeeded", c.url, c.key)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests left the VM", hits.Load())
	}
	if u, host, err := PutURL(""); err != nil || u != cloudsession.DefaultRelayURL+cloudrelay.PutPath || host != "relay.superbased.app" {
		t.Fatalf("default = %q %q %v", u, host, err)
	}
}

func TestShipNeverFollowsRedirects(t *testing.T) {
	var followed atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed.Add(1) }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	k, _ := cloudrelay.GenerateKey(nil)
	tok, _ := cloudrelay.NewToken(nil)
	s, _ := New(Options{Token: tok})
	err := s.Ship(context.Background(), srv.URL, k.PublicKey(), testMAC.String(), []byte(batch))
	var se *ShipError
	if !errors.As(err, &se) || se.Status != http.StatusTemporaryRedirect {
		t.Fatalf("err = %v", err)
	}
	if followed.Load() != 0 {
		t.Fatal("the redirect was followed")
	}
}

func TestShipRetryableTable(t *testing.T) {
	for status, want := range map[int]bool{408: true, 429: true, 500: true, 503: true, 400: false, 401: false, 409: false, 413: false} {
		if retryable(status) != want {
			t.Errorf("retryable(%d) != %v", status, want)
		}
	}
}
