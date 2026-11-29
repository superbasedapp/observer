package idjag

import (
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dpop/jose"
)

// mockIdP is a MOCK identity provider (plan decision D-33: no IdP tenant):
// a signing key generated in the test and its public JWK.
type mockIdP struct {
	issuer string
	alg    string
	kid    string
	signer crypto.Signer
	jwk    jose.JWK
}

func newMockIdP(t *testing.T, issuer, alg, kid string) mockIdP {
	t.Helper()
	signer, err := jose.GenerateKey(rand.Reader, alg)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := jose.PublicJWK(signer.Public(), alg, kid)
	if err != nil {
		t.Fatal(err)
	}
	return mockIdP{issuer: issuer, alg: alg, kid: kid, signer: signer, jwk: jwk}
}

func (m mockIdP) sign(t *testing.T, typ string, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jose.Sign(m.signer, jose.Header{Typ: typ, Alg: m.alg, Kid: m.kid}, payload)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

const (
	testAudience = "https://as.relay-target.example"
	testClient   = "relay-client-1"
)

var testNow = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

func goodClaims(iss string) map[string]any {
	return map[string]any{
		"iss": iss, "sub": "user-42", "aud": testAudience, "client_id": testClient,
		"jti": "jti-1", "iat": testNow.Unix(), "exp": testNow.Add(5 * time.Minute).Unix(),
		"resource": "https://api.relay-target.example/", "scope": "read:items write:items",
		"auth_time": testNow.Add(-time.Hour).Unix(),
	}
}

// memSeen is an in-memory jti record.
type memSeen struct {
	mu   sync.Mutex
	seen map[string]bool
	fail bool
}

func (m *memSeen) record(iss, jti string, _ time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return false, errors.New("jti store down")
	}
	k := iss + "\x00" + jti
	if m.seen[k] {
		return true, nil
	}
	m.seen[k] = true
	return false, nil
}

// TestIDJAGVerify: valid assertions verify (ES256, RS256 and EdDSA mock
// keys) and return their grant; every refusal names its check. One case
// per row of checks, plus the brief's named cases (expired, wrong issuer,
// wrong audience, wrong typ, replayed jti, alg none).
func TestIDJAGVerify(t *testing.T) {
	idp := newMockIdP(t, "https://idp.example", jose.AlgES256, "k1")
	rsa := newMockIdP(t, "https://idp-rsa.example", jose.AlgRS256, "r1")
	ed := newMockIdP(t, "https://idp-ed.example", jose.AlgEdDSA, "e1")
	other := newMockIdP(t, "https://idp.example", jose.AlgES256, "k1") // same kid, another key
	policy := Policy{
		Issuers: []TrustedIssuer{
			{Issuer: idp.issuer, Keys: []jose.JWK{idp.jwk}},
			{Issuer: rsa.issuer, Keys: []jose.JWK{rsa.jwk}},
			{Issuer: ed.issuer, Keys: []jose.JWK{ed.jwk}},
		},
		Audience: testAudience,
	}

	// Valid, on every mock algorithm.
	for _, m := range []mockIdP{idp, rsa, ed} {
		seen := &memSeen{seen: map[string]bool{}}
		g, err := Verify(policy, seen.record, Request{Assertion: m.sign(t, TypIDJAG, goodClaims(m.issuer)), ClientID: testClient, Now: testNow})
		if err != nil {
			t.Fatalf("%s valid: %v", m.alg, err)
		}
		if g.Issuer != m.issuer || g.Subject != "user-42" || g.ClientID != testClient || g.Audience != testAudience || g.JTI != "jti-1" ||
			len(g.Resource) != 1 || strings.Join(g.Scopes, ",") != "read:items,write:items" || !g.ExpiresAt.Equal(testNow.Add(5*time.Minute)) ||
			g.AuthTime.IsZero() {
			t.Fatalf("%s grant %+v", m.alg, g)
		}
	}

	with := func(patch map[string]any) map[string]any {
		c := goodClaims(idp.issuer)
		for k, v := range patch {
			if v == nil {
				delete(c, k)
				continue
			}
			c[k] = v
		}
		return c
	}
	noneToken := func() string {
		enc := base64.RawURLEncoding
		h, _ := json.Marshal(map[string]string{"typ": TypIDJAG, "alg": "none", "kid": "k1"})
		p, _ := json.Marshal(goodClaims(idp.issuer))
		return enc.EncodeToString(h) + "." + enc.EncodeToString(p) + "." + enc.EncodeToString([]byte("x"))
	}
	dupClaims := func() string {
		enc := base64.RawURLEncoding
		h, _ := json.Marshal(jose.Header{Typ: TypIDJAG, Alg: "ES256", Kid: "k1"})
		p := `{"iss":"` + idp.issuer + `","sub":"a","sub":"b"}`
		return enc.EncodeToString(h) + "." + enc.EncodeToString([]byte(p)) + "." + enc.EncodeToString([]byte("x"))
	}
	cases := []struct {
		name   string
		row    string
		token  string
		client string
		code   Code
	}{
		{name: "not a JWS", row: "parse", token: "not-a-jwt", code: CodeMalformed},
		{name: "wrong typ", row: "typ", token: idp.sign(t, "at+jwt", goodClaims(idp.issuer)), code: CodeType},
		{name: "alg none", row: "alg", token: noneToken(), code: CodeAlgorithm},
		{name: "duplicate claim", row: "claims", token: dupClaims(), code: CodeMalformed},
		{name: "wrong issuer", row: "issuer", token: idp.sign(t, TypIDJAG, with(map[string]any{"iss": "https://evil.example"})), code: CodeIssuer},
		{name: "unknown kid", row: "key", token: newMockIdP(t, idp.issuer, jose.AlgES256, "k9").sign(t, TypIDJAG, goodClaims(idp.issuer)), code: CodeUnknownKey},
		{name: "bad signature", row: "signature", token: other.sign(t, TypIDJAG, goodClaims(idp.issuer)), code: CodeSignature},
		{name: "wrong audience", row: "audience", token: idp.sign(t, TypIDJAG, with(map[string]any{"aud": "https://other-as.example"})), code: CodeAudience},
		{name: "wrong client", row: "client", token: idp.sign(t, TypIDJAG, with(map[string]any{"client_id": "someone-else"})), code: CodeClient},
		{name: "no subject", row: "subject", token: idp.sign(t, TypIDJAG, with(map[string]any{"sub": nil})), code: CodeSubject},
		{name: "expired", row: "times", token: idp.sign(t, TypIDJAG, with(map[string]any{"iat": testNow.Add(-20 * time.Minute).Unix(), "exp": testNow.Add(-15 * time.Minute).Unix()})), code: CodeExpired},
		{name: "issued in the future", row: "times", token: idp.sign(t, TypIDJAG, with(map[string]any{"iat": testNow.Add(10 * time.Minute).Unix(), "exp": testNow.Add(12 * time.Minute).Unix()})), code: CodeNotYetValid},
		{name: "lifetime too long", row: "times", token: idp.sign(t, TypIDJAG, with(map[string]any{"exp": testNow.Add(2 * time.Hour).Unix()})), code: CodeLifetime},
		{name: "bad resource", row: "grant", token: idp.sign(t, TypIDJAG, with(map[string]any{"resource": 42})), code: CodeMalformed},
		{name: "no jti", row: "jti", token: idp.sign(t, TypIDJAG, with(map[string]any{"jti": nil})), code: CodeJTI},
	}
	covered := map[string]bool{"jti": true} // the replay row is proved below too
	for _, tc := range cases {
		covered[tc.row] = true
		client := tc.client
		if client == "" {
			client = testClient
		}
		seen := &memSeen{seen: map[string]bool{}}
		_, err := Verify(policy, seen.record, Request{Assertion: tc.token, ClientID: client, Now: testNow})
		if !errors.Is(err, ErrInvalidGrant) || CodeOf(err) != tc.code {
			t.Errorf("%s: err %v (code %q), want %q", tc.name, err, CodeOf(err), tc.code)
		}
		if len(seen.seen) != 0 {
			t.Errorf("%s: a refused assertion recorded its jti", tc.name)
		}
	}
	for _, c := range checks {
		if !covered[c.name] {
			t.Errorf("check row %q has no case", c.name)
		}
	}

	// An aud list containing this server passes (draft -06 section 4.4.1).
	seen := &memSeen{seen: map[string]bool{}}
	listAud := idp.sign(t, TypIDJAG, with(map[string]any{"aud": []string{"https://other.example", testAudience}, "jti": "jti-list"}))
	if _, err := Verify(policy, seen.record, Request{Assertion: listAud, ClientID: testClient, Now: testNow}); err != nil {
		t.Fatalf("aud list: %v", err)
	}

	// Replay: the same jti twice; a failing record fails closed; no record
	// wired refuses.
	tok := idp.sign(t, TypIDJAG, goodClaims(idp.issuer))
	seen = &memSeen{seen: map[string]bool{}}
	if _, err := Verify(policy, seen.record, Request{Assertion: tok, ClientID: testClient, Now: testNow}); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if _, err := Verify(policy, seen.record, Request{Assertion: tok, ClientID: testClient, Now: testNow}); CodeOf(err) != CodeReplayed {
		t.Fatalf("replayed jti: %v", err)
	}
	if _, err := Verify(policy, (&memSeen{fail: true}).record, Request{Assertion: tok, ClientID: testClient, Now: testNow}); err == nil || errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("a failing jti record: %v, want its own error (fail closed)", err)
	}
	if _, err := Verify(policy, nil, Request{Assertion: tok, ClientID: testClient, Now: testNow}); CodeOf(err) != CodeJTI {
		t.Fatalf("no jti record: %v", err)
	}
	// An allowlist without the token's algorithm refuses it.
	es, _ := jose.NewAlgSet(jose.AlgEdDSA)
	p2 := policy
	p2.Algs = es
	if _, err := Verify(p2, (&memSeen{seen: map[string]bool{}}).record, Request{Assertion: tok, ClientID: testClient, Now: testNow}); CodeOf(err) != CodeAlgorithm {
		t.Fatalf("alg outside the allowlist: %v", err)
	}
	// No error text quotes the assertion.
	_, err := Verify(policy, nil, Request{Assertion: tok + "x", ClientID: testClient, Now: testNow})
	if err == nil || strings.Contains(err.Error(), tok[:20]) {
		t.Fatalf("error text: %v", err)
	}
}
