package webhooksign

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

// The fixed test vector (also in the lane handback's docs text): a receiver
// in any language must compute exactly this value.
const (
	vectorSecret = "whsec_vector_secret_do_not_use"
	vectorUnix   = 1764115200 // 2025-11-26T00:00:00Z
	vectorBody   = `{"budget_id":"b-1","threshold":0.8}`
	vectorMAC    = "545090daa228cfd9e8e741c8a3a58afa0aa8d2d09d26ef45cdcb2cf7f4574cce"
	vectorHeader = "t=1764115200,v1=" + vectorMAC
)

func TestWebhookSignatureVerifies(t *testing.T) {
	ts := time.Unix(vectorUnix, 0)
	got, err := Sign([]byte(vectorSecret), ts, []byte(vectorBody))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if got != vectorHeader {
		t.Fatalf("Sign = %q, want the fixed vector %q", got, vectorHeader)
	}
	if err := Verify([]byte(vectorSecret), vectorHeader, []byte(vectorBody), ts.Add(time.Minute), 0); err != nil {
		t.Fatalf("Verify(vector) = %v, want nil", err)
	}
	// Upper-case hex is the same value.
	if err := Verify([]byte(vectorSecret), "t=1764115200,v1="+strings.ToUpper(vectorMAC), []byte(vectorBody), ts, 0); err != nil {
		t.Fatalf("Verify(upper-case hex) = %v", err)
	}
}

func TestVerifyRules(t *testing.T) {
	secret := []byte(vectorSecret)
	body := []byte(vectorBody)
	at := time.Unix(vectorUnix, 0)
	cases := []struct {
		name   string
		secret []byte
		header string
		body   []byte
		now    time.Time
		tol    time.Duration
		want   error
	}{
		{"no secret", nil, vectorHeader, body, at, 0, ErrNoSecret},
		{"no header", secret, "  ", body, at, 0, ErrNoSignature},
		{"no t", secret, "v1=" + vectorMAC, body, at, 0, ErrMalformed},
		{"no v1", secret, "t=1764115200", body, at, 0, ErrMalformed},
		{"two t", secret, "t=1,t=1764115200,v1=" + vectorMAC, body, at, 0, ErrMalformed},
		{"bad t", secret, "t=abc,v1=" + vectorMAC, body, at, 0, ErrMalformed},
		{"no equals", secret, "t=1764115200,v1", body, at, 0, ErrMalformed},
		{"too old", secret, vectorHeader, body, at.Add(DefaultTolerance + time.Second), 0, ErrTimestamp},
		{"too new", secret, vectorHeader, body, at.Add(-DefaultTolerance - time.Second), 0, ErrTimestamp},
		{"narrow tolerance", secret, vectorHeader, body, at.Add(2 * time.Second), time.Second, ErrTimestamp},
		{"body changed", secret, vectorHeader, []byte(vectorBody + " "), at, 0, ErrMismatch},
		{"wrong secret", []byte("whsec_other"), vectorHeader, body, at, 0, ErrMismatch},
		{"timestamp changed", secret, "t=1764115201,v1=" + vectorMAC, body, at, 0, ErrMismatch},
		{"rotation: second v1 matches", secret, "t=1764115200,v1=00ff,v1=" + vectorMAC, body, at, 0, nil},
		{"unknown key ignored", secret, "t=1764115200,v0=zz,v1=" + vectorMAC, body, at, 0, nil},
		{"at tolerance edge", secret, vectorHeader, body, at.Add(DefaultTolerance), 0, nil},
	}
	for _, c := range cases {
		err := Verify(c.secret, c.header, c.body, c.now, c.tol)
		if !errors.Is(err, c.want) || (c.want == nil && err != nil) {
			t.Errorf("%s: Verify = %v, want %v", c.name, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), vectorMAC) {
			t.Errorf("%s: error carries the MAC: %v", c.name, err)
		}
	}
}

func TestSignRefusesEmptySecret(t *testing.T) {
	if _, err := Sign(nil, time.Now(), []byte("x")); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("Sign(nil secret) = %v, want ErrNoSecret", err)
	}
}

func TestNewSecret(t *testing.T) {
	s, err := NewSecret(bytes.NewReader(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}
	if !strings.HasPrefix(s, SecretPrefix) || len(s) != len(SecretPrefix)+43 {
		t.Fatalf("NewSecret = %d chars with prefix %v", len(s), strings.HasPrefix(s, SecretPrefix))
	}
	if _, err := NewSecret(bytes.NewReader([]byte{1, 2})); err == nil {
		t.Fatal("NewSecret on a short reader should fail")
	}
	a, _ := NewSecret(nil)
	b, _ := NewSecret(nil)
	if a == b {
		t.Fatal("two crypto/rand secrets are equal")
	}
}
