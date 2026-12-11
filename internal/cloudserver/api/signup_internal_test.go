package api

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

func TestSignupNetPrefix(t *testing.T) {
	for _, tc := range []struct{ ip, want string }{
		{"203.0.113.7", "203.0.113.0/24"},
		{"203.0.113.255", "203.0.113.0/24"},
		{"2001:db8:1:2::5", "2001:db8:1::/48"},
		{"2001:db8:1:ffff:ffff:ffff:ffff:ffff", "2001:db8:1::/48"},
		{"::ffff:198.51.100.9", "198.51.100.0/24"}, // IPv4-mapped IPv6 is its IPv4
		{" 192.0.2.1 ", "192.0.2.0/24"},
		{"fe80::1%eth0", ""}, // a zone is never a client identity
		{"203.0.113.7:443", ""},
		{"not-an-ip", ""},
		{"", ""},
	} {
		got, ok := signupNetPrefix(tc.ip)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("signupNetPrefix(%q) = %q %v, want %q", tc.ip, got, ok, tc.want)
		}
	}
}

func TestSignupUAFamily(t *testing.T) {
	for _, tc := range []struct{ ua, want string }{
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "chrome/desktop"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", "edge/desktop"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15", "safari/desktop"},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "safari/mobile"},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1", "chrome/mobile"},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "firefox/desktop"},
		{"Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36", "samsung/mobile"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 OPR/115.0.0.0", "opera/desktop"},
		{"curl/8.5.0", "cli/unknown"},
		{"Go-http-client/1.1", "cli/unknown"},
		{"SomethingElse/1.0", "other/unknown"},
		{"", "unknown/unknown"},
	} {
		got := signupUAFamily(tc.ua)
		if got != tc.want {
			t.Errorf("signupUAFamily(%q) = %q, want %q", tc.ua, got, tc.want)
		}
		if !testUAFamilyRe(got) {
			t.Errorf("%q is outside the billing contract's vocabulary", got)
		}
	}
}

// testUAFamilyRe checks a family against the billing contract's closed
// vocabulary (sandhold_server internal/billing/signup.go uaFamilyRe).
func testUAFamilyRe(s string) bool {
	b, p, ok := strings.Cut(s, "/")
	browsers := map[string]bool{"chrome": true, "edge": true, "firefox": true, "safari": true, "opera": true, "samsung": true, "other": true, "cli": true, "unknown": true}
	platforms := map[string]bool{"desktop": true, "mobile": true, "unknown": true}
	return ok && browsers[b] && platforms[p]
}

// The prefix comes from the trusted client address (edgeClientIP): with
// the edge off the TCP peer, X-Forwarded-For never; behind the edge, the
// address the edge middleware authenticated and put in the context. With
// central billing off no prefix is computed at all.
func TestSignupRecordForUsesTrustedClientIP(t *testing.T) {
	txn := store.AuthTransaction{SignupAccept: SignupAccept(), SignupAcceptedAt: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	r := httptest.NewRequest("GET", "/portal/auth/workos/callback", nil)
	r.RemoteAddr = "198.51.100.23:4444"
	r.Header.Set("X-Forwarded-For", "203.0.113.5")
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0")

	off := &Server{now: time.Now}
	rec := off.signupRecordFor(r, txn)
	if rec == nil || len(rec.Acceptances) != len(signupDocuments) || rec.QueueBilling || rec.NetPrefix != "" || rec.UAFamily != "" {
		t.Fatalf("flag off: %+v", rec)
	}
	if !rec.AcceptedAt.Equal(txn.SignupAcceptedAt) {
		t.Errorf("accepted at %s, want the start's %s", rec.AcceptedAt, txn.SignupAcceptedAt)
	}

	on := &Server{now: time.Now, centralBilling: nopCentralBilling{}}
	rec = on.signupRecordFor(r, txn)
	if !rec.QueueBilling || rec.NetPrefix != "198.51.100.0/24" || rec.UAFamily != "firefox/desktop" {
		t.Fatalf("edge off: %+v (X-Forwarded-For must not count)", rec)
	}

	// Behind the edge: the middleware's authenticated client IP.
	edged := r.WithContext(context.WithValue(r.Context(), clientIPContextKey{}, "2001:db8:abcd:12::7"))
	if rec = on.signupRecordFor(edged, txn); rec.NetPrefix != "2001:db8:abcd::/48" {
		t.Fatalf("edge on: %+v", rec)
	}
	// And the edge refuses a forwarded header from an untrusted peer.
	cfg := parseEdgeConfig(EdgeConfig{TrustedPeerCIDRs: []string{"10.0.0.0/8"}, AuthSecret: "s"})
	if _, err := cfg.edgeRequestIP(r); err == nil {
		t.Fatal("an untrusted peer's forwarded address was accepted")
	}

	// No acceptance on the transaction: no record.
	if rec := on.signupRecordFor(r, store.AuthTransaction{}); rec != nil {
		t.Fatalf("no acceptance: %+v", rec)
	}
}

// nopCentralBilling is a configured central billing that accepts every
// record (signupRecordFor reads only whether one is configured).
type nopCentralBilling struct{}

func (nopCentralBilling) RecordSignup(context.Context, string, []CentralBillingAcceptance, *CentralBillingSignals) error {
	return nil
}

func TestSignupAcceptCanonical(t *testing.T) {
	acc := signupAcceptances(SignupAccept())
	if len(acc) != len(signupDocuments) {
		t.Fatalf("%v", acc)
	}
	for i, d := range signupDocuments {
		if acc[i].Doc != d.Doc || acc[i].Version != d.Version {
			t.Errorf("%d: %+v vs %+v", i, acc[i], d)
		}
	}
	if signupAcceptances("garbage") != nil {
		t.Error("a garbled list parsed")
	}
}
