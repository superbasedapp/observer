package httprelay

import (
	"errors"
	"math"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

// goodTarget is a valid target every row case starts from.
func goodTarget() Target {
	return Target{
		ID:                  "search",
		BaseURL:             "https://api.example.com/v2/",
		Methods:             []string{"GET", "POST", "GET"},
		PathPrefixes:        []string{"/search", "/items"},
		CredentialHeader:    "authorization",
		CredentialScheme:    "Bearer",
		ExtraRequestHeaders: []string{"x-request-tag"},
		PerCallUSD:          0.002,
	}
}

// TestValidateTargetRows: one case per targetRules row, plus the
// normalization a valid target gets.
func TestValidateTargetRows(t *testing.T) {
	got, err := ValidateTarget(goodTarget())
	if err != nil {
		t.Fatalf("good target: %v", err)
	}
	if got.BaseURL != "https://api.example.com/v2" {
		t.Errorf("base URL = %q, want the trailing slash trimmed", got.BaseURL)
	}
	if !reflect.DeepEqual(got.Methods, []string{"GET", "POST"}) {
		t.Errorf("methods = %v, want deduplicated", got.Methods)
	}
	if !reflect.DeepEqual(got.PathPrefixes, []string{"/items", "/search"}) {
		t.Errorf("prefixes = %v, want sorted", got.PathPrefixes)
	}
	if got.CredentialHeader != "Authorization" || !reflect.DeepEqual(got.ExtraRequestHeaders, []string{"X-Request-Tag"}) {
		t.Errorf("headers not canonical: %q %v", got.CredentialHeader, got.ExtraRequestHeaders)
	}
	if got.MaxResponseBytes != DefaultMaxResponseBytes || got.Timeout != DefaultTimeout || got.ConnectTimeout != DefaultConnectTimeout {
		t.Errorf("defaults not filled: %d %s %s", got.MaxResponseBytes, got.Timeout, got.ConnectTimeout)
	}

	cases := []struct {
		rule string
		mut  func(*Target)
	}{
		{"id", func(t *Target) { t.ID = "Search" }},
		{"id", func(t *Target) { t.ID = "_relay" }},
		{"id", func(t *Target) { t.ID = strings.Repeat("a", 33) }},
		{"base_url", func(t *Target) { t.BaseURL = "http://api.example.com" }},
		{"base_url", func(t *Target) { t.BaseURL = "https://user:pw@api.example.com" }},
		{"base_url", func(t *Target) { t.BaseURL = "https://api.example.com/?q=1" }},
		{"base_url", func(t *Target) { t.BaseURL = "https://api.example.com/#frag" }},
		{"base_url", func(t *Target) { t.BaseURL = "https:///nohost" }},
		{"base_url", func(t *Target) { t.BaseURL = "https://10.0.0.5/api" }},
		{"base_url", func(t *Target) { t.BaseURL = "https://169.254.169.254/latest" }},
		{"base_url", func(t *Target) { t.BaseURL = "https://[::1]/" }},
		{"base_url", func(t *Target) { t.BaseURL = "https://127.0.0.1:8443/" }},
		{"base_url", func(t *Target) { t.BaseURL = "https://api.example.com:99999/" }},
		{"base_url", func(t *Target) { t.BaseURL = "https://api.example.com/a/../b" }},
		{"base_url", func(t *Target) { t.BaseURL = "https://api.example.com/a%2Fb" }},
		{"methods", func(t *Target) { t.Methods = nil }},
		{"methods", func(t *Target) { t.Methods = []string{"get"} }},
		{"methods", func(t *Target) { t.Methods = []string{"CONNECT"} }},
		{"path_prefixes", func(t *Target) { t.PathPrefixes = nil }},
		{"path_prefixes", func(t *Target) { t.PathPrefixes = []string{"search"} }},
		{"path_prefixes", func(t *Target) { t.PathPrefixes = []string{"/a/../b"} }},
		{"path_prefixes", func(t *Target) { t.PathPrefixes = []string{"/a//b"} }},
		{"path_prefixes", func(t *Target) { t.PathPrefixes = []string{"/a?x"} }},
		{"path_prefixes", func(t *Target) { t.PathPrefixes = []string{"/a%2fb"} }},
		{"path_prefixes", func(t *Target) { t.PathPrefixes = []string{`/a\b`} }},
		{"path_prefixes", func(t *Target) { t.PathPrefixes = []string{"/a/"} }},
		{"credential_header", func(t *Target) { t.CredentialHeader = ""; t.CredentialScheme = "Bearer" }},
		{"credential_header", func(t *Target) { t.CredentialHeader = "Host" }},
		{"credential_header", func(t *Target) { t.CredentialHeader = "X-Superbased-User" }},
		{"credential_header", func(t *Target) { t.CredentialHeader = "Bad Header" }},
		{"credential_header", func(t *Target) { t.CredentialScheme = "Bea rer" }},
		{"extra_request_headers", func(t *Target) { t.ExtraRequestHeaders = []string{"Cookie"} }},
		{"extra_request_headers", func(t *Target) { t.ExtraRequestHeaders = []string{"X-Api-Key"} }},
		{"extra_request_headers", func(t *Target) { t.ExtraRequestHeaders = []string{"X-Session-Id"} }},
		{"extra_request_headers", func(t *Target) { t.ExtraRequestHeaders = []string{"X-Sbo-Upstream"} }},
		{"extra_request_headers", func(t *Target) {
			t.CredentialHeader, t.CredentialScheme = "X-Vendor-Key", ""
			t.ExtraRequestHeaders = []string{"x-vendor-key"}
		}},
		{"per_call_usd", func(t *Target) { t.PerCallUSD = -0.01 }},
		{"per_call_usd", func(t *Target) { t.PerCallUSD = math.NaN() }},
		{"per_call_usd", func(t *Target) { t.PerCallUSD = MaxPerCallUSD + 1 }},
		{"max_response_bytes", func(t *Target) { t.MaxResponseBytes = MaxResponseBytesCeiling + 1 }},
		{"max_response_bytes", func(t *Target) { t.MaxResponseBytes = -1 }},
		{"timeouts", func(t *Target) { t.Timeout = MaxTimeout + time.Second }},
		{"timeouts", func(t *Target) { t.Timeout = 5 * time.Second; t.ConnectTimeout = 6 * time.Second }},
	}
	for _, tc := range cases {
		tg := goodTarget()
		tc.mut(&tg)
		_, err := ValidateTarget(tg)
		if !errors.Is(err, ErrInvalidTarget) || !strings.Contains(err.Error(), ": "+tc.rule+": ") {
			t.Errorf("%s case %+v: err = %v, want the %s rule's refusal", tc.rule, tg, err, tc.rule)
		}
	}
	// A free target (price 0, stated) and a credential-less target are valid.
	free := goodTarget()
	free.PerCallUSD, free.CredentialHeader, free.CredentialScheme = 0, "", ""
	if _, err := ValidateTarget(free); err != nil {
		t.Errorf("free, credential-less target: %v", err)
	}
}

// TestPublicAddr pins the write-time IP-literal classes.
func TestPublicAddr(t *testing.T) {
	cases := map[string]bool{
		"93.184.216.34": true, "2606:2800:220:1::1": true,
		"10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false, "127.0.0.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "224.0.0.1": false,
		"::1": false, "fe80::1": false, "fd00::1": false, "2001:db8::1": false, "::ffff:10.0.0.1": false,
		"203.0.113.7": false, "198.18.0.1": false,
	}
	for s, want := range cases {
		if got := PublicAddr(netip.MustParseAddr(s)); got != want {
			t.Errorf("PublicAddr(%s) = %v, want %v", s, got, want)
		}
	}
}

// TestHTTPRelayPathRules: OutboundURL's rules, one case per refusal and the
// joins it builds.
func TestHTTPRelayPathRules(t *testing.T) {
	tg, err := ValidateTarget(goodTarget())
	if err != nil {
		t.Fatal(err)
	}
	ok := []struct {
		rest, query, want string
	}{
		{"/search", "", "https://api.example.com/v2/search"},
		{"/search/", "", "https://api.example.com/v2/search/"},
		{"/search/q", "a=1&b=two", "https://api.example.com/v2/search/q?a=1&b=two"},
		{"/items/a%20b", "", "https://api.example.com/v2/items/a%20b"},
	}
	for _, c := range ok {
		got, err := OutboundURL(tg, c.rest, c.query)
		if err != nil || got != c.want {
			t.Errorf("OutboundURL(%q, %q) = %q, %v; want %q", c.rest, c.query, got, err, c.want)
		}
	}
	refused := []string{
		"",                 // the base itself is under no prefix
		"/",                // nor is the root
		"/other",           // outside every prefix
		"/searchx",         // a prefix is matched on a segment boundary
		"/search/../admin", // dot-dot
		"/search/./q",      // dot
		"/search//q",       // empty segment
		"/search/a%2Fb",    // encoded slash
		"/search/a%5cb",    // encoded backslash
		`/search/a\b`,      // backslash
		"/search/%2e%2e/x", // encoded dot-dot
		"/search/a%zz",     // bad percent-encoding
		"/search/a%00",     // NUL
		"search",           // not rooted
		"/search/\x01",     // control character
	}
	for _, rest := range refused {
		if got, err := OutboundURL(tg, rest, ""); !errors.Is(err, ErrPathRefused) {
			t.Errorf("OutboundURL(%q) = %q, %v; want ErrPathRefused", rest, got, err)
		}
	}
	// A "/" prefix admits every canonical path, the base and the root too.
	all := tg
	all.PathPrefixes = []string{"/"}
	for _, rest := range []string{"", "/", "/anything/at/all"} {
		if _, err := OutboundURL(all, rest, ""); err != nil {
			t.Errorf("prefix /: OutboundURL(%q): %v", rest, err)
		}
	}
	root, _ := ValidateTarget(Target{ID: "r", BaseURL: "https://api.example.com", Methods: []string{"GET"}, PathPrefixes: []string{"/"}})
	if got, _ := OutboundURL(root, "", ""); got != "https://api.example.com/" {
		t.Errorf("no base path, no rest = %q, want the host root", got)
	}
	// Method rules.
	if !MethodAllowed(tg, "GET") || MethodAllowed(tg, "DELETE") || MethodAllowed(tg, "get") {
		t.Error("MethodAllowed wrong")
	}
	if AllowHeader(tg) != "GET, POST" {
		t.Errorf("AllowHeader = %q", AllowHeader(tg))
	}
}

// TestHTTPRelayHeaderAllowLists: the request allow-list forwards the base set
// and the target's extras only, never the caller's key, a credential-like
// header, a header the relay owns or the target's credential header; the
// response allow-list never relays Set-Cookie.
func TestHTTPRelayHeaderAllowLists(t *testing.T) {
	tg, _ := ValidateTarget(goodTarget())
	in := map[string][]string{
		"Accept": {"application/json"}, "accept-language": {"en"}, "Content-Type": {"application/json"},
		"If-None-Match": {`"abc"`}, "User-Agent": {"agent/1"}, "X-Request-Tag": {"t1"},
		// Never forwarded:
		"Authorization": {"Bearer sbo_vk_caller"}, "X-Api-Key": {"sbo_vk_caller"}, "Cookie": {"s=1"},
		"X-Superbased-User": {"alice"}, "X-Sbo-Request-Id": {"r1"}, "Host": {"evil"}, "Connection": {"close"},
		"Proxy-Authorization": {"x"}, "X-Forwarded-For": {"1.2.3.4"}, "X-Other": {"o"},
		"If-Auth-Token": {"x"}, "X-Access-Token": {"x"},
	}
	got := RequestHeaders(tg, in)
	want := map[string][]string{
		"Accept": {"application/json"}, "Accept-Language": {"en"}, "Content-Type": {"application/json"},
		"If-None-Match": {`"abc"`}, "User-Agent": {"agent/1"}, "X-Request-Tag": {"t1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("RequestHeaders = %v\nwant %v", got, want)
	}
	// A target whose credential header is X-Vendor-Key strips a caller's own.
	v := tg
	v.CredentialHeader = "X-Vendor-Key"
	if h := RequestHeaders(v, map[string][]string{"X-Vendor-Key": {"caller"}}); len(h) != 0 {
		t.Errorf("caller's copy of the credential header forwarded: %v", h)
	}

	resp := ResponseHeaders(map[string][]string{
		"Content-Type": {"application/json"}, "Content-Language": {"en"}, "Cache-Control": {"no-store"},
		"ETag": {`"e"`}, "Last-Modified": {"x"}, "Retry-After": {"3"},
		"Set-Cookie": {"s=1"}, "Server": {"x"}, "X-Vendor-Debug": {"d"}, "Location": {"https://elsewhere"},
	})
	wantResp := map[string][]string{
		"Content-Type": {"application/json"}, "Content-Language": {"en"}, "Cache-Control": {"no-store"},
		"Etag": {`"e"`}, "Last-Modified": {"x"}, "Retry-After": {"3"},
	}
	if !reflect.DeepEqual(resp, wantResp) {
		t.Errorf("ResponseHeaders = %v\nwant %v", resp, wantResp)
	}

	// The credential header rows.
	name, value, ok, err := CredentialHeaderFor(tg, " tok-123 ")
	if err != nil || !ok || name != "Authorization" || value != "Bearer tok-123" {
		t.Errorf("CredentialHeaderFor = %q %q %v %v", name, value, ok, err)
	}
	raw := tg
	raw.CredentialHeader, raw.CredentialScheme = "x-vendor-key", ""
	if name, value, ok, _ := CredentialHeaderFor(raw, "k"); !ok || name != "X-Vendor-Key" || value != "k" {
		t.Errorf("no scheme: %q %q %v", name, value, ok)
	}
	none := tg
	none.CredentialHeader = ""
	if _, _, ok, err := CredentialHeaderFor(none, "k"); ok || err != nil {
		t.Errorf("no credential header: ok=%v err=%v", ok, err)
	}
	for _, bad := range []string{"", "a\r\nX-Injected: 1", "a\x00b"} {
		_, _, ok, err := CredentialHeaderFor(tg, bad)
		if ok || !errors.Is(err, ErrCredentialUnusable) || strings.Contains(err.Error(), "Injected") {
			t.Errorf("credential %q: ok=%v err=%v, want ErrCredentialUnusable without the value", bad, ok, err)
		}
	}
	for ce, want := range map[string]bool{"": false, "identity": false, " Identity ": false, "gzip": true, "br": true} { //nolint:gocritic // the padding is the case: the encoding is trimmed and folded
		if EncodedBody(ce) != want {
			t.Errorf("EncodedBody(%q) != %v", ce, want)
		}
	}
}

// TestHTTPRelayBookingTable: one case per row, and an unknown outcome is
// never free.
func TestHTTPRelayBookingTable(t *testing.T) {
	cases := []struct {
		o       Outcome
		charged bool
	}{
		{OutcomeRefusedBeforeSend, false},
		{OutcomeSent, true},
		{OutcomeRedirectRefused, true},
		{OutcomeTimeoutAfterSend, true},
		{OutcomeResponseTooLarge, true},
		{OutcomeClientGoneAfterSend, true},
		{OutcomeErrorAfterSend, true},
		{"something_new", true},
	}
	if len(bookingTable)+1 != len(cases) {
		t.Fatalf("bookingTable has %d rows; every row needs a case here", len(bookingTable))
	}
	for _, tc := range cases {
		b := BookingFor(tc.o)
		if b.Charged != tc.charged || b.Sent != tc.charged {
			t.Errorf("BookingFor(%s) = %+v, want charged=sent=%v", tc.o, b, tc.charged)
		}
		want := 0.0
		if tc.charged {
			want = 0.25
		}
		if got := b.USD(0.25); got != want {
			t.Errorf("BookingFor(%s).USD = %v, want %v", tc.o, got, want)
		}
	}
}

// TestBodyRoundTrip: the stored body carries every configuration field.
func TestBodyRoundTrip(t *testing.T) {
	tg, _ := ValidateTarget(goodTarget())
	raw, err := EncodeBody(tg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "base_url") || strings.Contains(string(raw), "credential_ref") {
		t.Errorf("the body carries a column's field: %s", raw)
	}
	back := Target{ID: tg.ID, BaseURL: tg.BaseURL, PerCallUSD: tg.PerCallUSD}
	if err := DecodeBody(raw, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, tg) {
		t.Errorf("round trip:\n got %+v\nwant %+v", back, tg)
	}
}

// TestThirdPartyNotice says the plain-words facts and makes no hosted claim.
func TestThirdPartyNotice(t *testing.T) {
	n := ThirdPartyNotice("https://api.example.com/v2")
	for _, must := range []string{"request content", "credential", "https://api.example.com/v2", "off until an admin turns it on"} {
		if !strings.Contains(n, must) {
			t.Errorf("notice lacks %q: %s", must, n)
		}
	}
	if strings.Contains(strings.ToLower(n), "hosted") {
		t.Errorf("notice mentions a hosted gateway: %s", n)
	}
	if !(Target{Enabled: true, ThirdPartyAck: true}).Usable() || (Target{Enabled: true}).Usable() || (Target{ThirdPartyAck: true}).Usable() {
		t.Error("Usable wrong")
	}
}
