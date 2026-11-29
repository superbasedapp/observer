package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/models"
)

// TestGatewayLadder_TerminalDirectStampsTheTurnDirect is W2-LEDGER request
// LEDGER-3: a turn the ladder served through its custody-acked terminalDirect
// rung went straight to the provider and was never reserved by the gateway, so
// it is stamped route direct / authority node (the ledger of record then counts
// it on the node). A turn served by the primary or a fallback gateway keeps
// the gateway stamps.
func TestGatewayLadder_TerminalDirectStampsTheTurnDirect(t *testing.T) {
	const body = `{"model":"m","messages":[{"role":"user","content":"hi"}]}`
	cases := []struct {
		name          string
		build         func(t *testing.T, sink *fakeSink) *Proxy
		wantRoute     string
		wantAuthority string
	}{
		{
			name: "terminal direct (custody acked) is a direct turn",
			build: func(t *testing.T, sink *fakeSink) *Proxy {
				primary := newStatusUpstream(t, http.StatusServiceUnavailable)
				openai := newCountingUpstream(t)
				return mustGatewayProxy(t, Options{
					OpenAIUpstream: openai.srv.URL, Sink: sink,
					VirtualKeySource: &fakeVirtualKeySource{key: "sbo-vk", gen: 1}, GatewayFleetAlerter: &recordingAlerter{},
				}, primary.srv.URL, nil, terminalDirect, true)
			},
			wantRoute: models.TurnRouteDirect, wantAuthority: models.TurnAuthorityNode,
		},
		{
			name: "a fallback gateway keeps the gateway stamps",
			build: func(t *testing.T, sink *fakeSink) *Proxy {
				primary := newStatusUpstream(t, http.StatusServiceUnavailable)
				fallback := newCountingUpstream(t)
				return mustGatewayProxy(t, Options{
					OpenAIUpstream: "https://api.openai.example", Sink: sink,
					VirtualKeySource: &fakeVirtualKeySource{key: "sbo-vk", gen: 1}, GatewayFleetAlerter: &recordingAlerter{},
				}, primary.srv.URL, []string{fallback.srv.URL}, terminalDirect, true)
			},
			wantRoute: models.TurnRouteGateway, wantAuthority: models.TurnAuthorityGateway,
		},
		{
			name: "the primary gateway keeps the gateway stamps",
			build: func(t *testing.T, sink *fakeSink) *Proxy {
				primary := newCountingUpstream(t)
				return mustGatewayProxy(t, Options{
					OpenAIUpstream: "https://api.openai.example", Sink: sink,
					VirtualKeySource: &fakeVirtualKeySource{key: "sbo-vk", gen: 1}, GatewayFleetAlerter: &recordingAlerter{},
				}, primary.srv.URL, nil, terminalDirect, true)
			},
			wantRoute: models.TurnRouteGateway, wantAuthority: models.TurnAuthorityGateway,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := &fakeSink{}
			p := tc.build(t, sink)
			ts := httptest.NewServer(p.Handler())
			defer ts.Close()
			resp := doPost(t, ts.URL+"/v1/chat/completions", body, func(r *http.Request) {
				r.Header.Set("Authorization", "Bearer sk-dev")
			})
			_ = readBody(t, resp)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			turns := sink.all()
			if len(turns) == 0 {
				t.Fatal("no turn captured")
			}
			for _, tr := range turns {
				if tr.Route != tc.wantRoute || tr.AuthoritySource != tc.wantAuthority {
					t.Fatalf("turn stamped route %q / authority %q, want %q / %q", tr.Route, tr.AuthoritySource, tc.wantRoute, tc.wantAuthority)
				}
			}
		})
	}
}

// TestGatewayLadderWentDirect pins the origin rule the re-stamp reads.
func TestGatewayLadderWentDirect(t *testing.T) {
	mustURL := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	ladder := []*url.URL{mustURL("https://gw.example.test"), mustURL("https://gw2.example.test:8443")}
	direct := mustURL("https://api.openai.example")
	respTo := func(u string) *http.Response {
		return &http.Response{Request: &http.Request{URL: mustURL(u)}}
	}
	cases := []struct {
		name string
		resp *http.Response
		want bool
	}{
		{"no response", nil, false},
		{"a synthetic reply carries no request", &http.Response{}, false},
		{"the primary gateway", respTo("https://gw.example.test/v1/chat/completions"), false},
		{"a fallback gateway (port matters)", respTo("https://gw2.example.test:8443/v1/chat/completions"), false},
		{"the direct provider", respTo("https://API.openai.example/v1/chat/completions"), true},
		{"some other origin is not called direct", respTo("https://elsewhere.example/v1"), false},
	}
	for _, tc := range cases {
		if got := gatewayLadderWentDirect(tc.resp, ladder, direct); got != tc.want {
			t.Fatalf("%s: gatewayLadderWentDirect = %v, want %v", tc.name, got, tc.want)
		}
	}
	if gatewayLadderWentDirect(respTo("https://api.openai.example/v1"), ladder, nil) {
		t.Fatal("no direct upstream: never direct")
	}
	// A direct upstream that is also a ladder endpoint is the gateway's.
	if gatewayLadderWentDirect(respTo("https://gw.example.test/v1"), ladder, mustURL("https://gw.example.test")) {
		t.Fatal("an origin shared with a ladder endpoint must read as the gateway")
	}
}
