package api_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/api"
)

// TestSignupStartNeedsThePagesNonce pins fork review CLD-3: a sign-up start
// that carries the documents' list records an acceptance only with the
// one-time nonce the sign-up page asked for in the same browser. A crafted
// link, a nonce from another browser, a wrong or repeated nonce, and a
// nonce used twice are all refused before any transaction is minted.
func TestSignupStartNeedsThePagesNonce(t *testing.T) {
	h := newSignupHarness(t, nil)
	acc := "?screen_hint=sign-up&accept=" + url.QueryEscape(api.SignupAccept())

	refused := func(name string, hc *http.Client, query string) {
		t.Helper()
		state, resp := h.startFlowNoAccept(t, hc, query)
		if resp.StatusCode != http.StatusBadRequest || state != "" {
			t.Fatalf("%s: status=%d txn=%q, want 400 and no transaction", name, resp.StatusCode, state)
		}
		assertCode(t, resp, "acceptance_unconfirmed")
	}

	refused("crafted link", newBrowser(t), acc)
	other := signupNonce(t, newBrowser(t), h.srv.URL, "")
	refused("another browser's nonce", newBrowser(t), acc+"&accept_nonce="+url.QueryEscape(other))

	hc := newBrowser(t)
	_ = signupNonce(t, hc, h.srv.URL, "")
	refused("wrong nonce", hc, acc+"&accept_nonce=not-the-one")

	hc = newBrowser(t)
	n := signupNonce(t, hc, h.srv.URL, "")
	refused("repeated nonce", hc, acc+"&accept_nonce="+url.QueryEscape(n)+"&accept_nonce="+url.QueryEscape(n))

	// The page's own nonce starts the sign-up once; the second start with
	// the same nonce is refused, because the first consumed it.
	hc = newBrowser(t)
	n = signupNonce(t, hc, h.srv.URL, "")
	state, resp := h.startFlowNoAccept(t, hc, acc+"&accept_nonce="+url.QueryEscape(n))
	if resp.StatusCode != http.StatusFound || state == "" {
		t.Fatalf("page's nonce: status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	refused("nonce used twice", hc, acc+"&accept_nonce="+url.QueryEscape(n))

	// A sign-in (no accept) needs no nonce.
	if _, resp := h.startFlowNoAccept(t, newBrowser(t), ""); resp.StatusCode != http.StatusFound {
		t.Fatalf("plain sign-in start: %d", resp.StatusCode)
	}
}

// TestSignupAcceptanceEndpoint pins what the nonce route takes: the current
// list as JSON from the portal's own origin, answered with a nonce that is
// also set in an HttpOnly, SameSite=Strict, 10-minute cookie.
func TestSignupAcceptanceEndpoint(t *testing.T) {
	h := newSignupHarness(t, nil)
	current, _ := json.Marshal(map[string]string{"accept": api.SignupAccept()})
	cases := []struct {
		name, ctype, origin, body string
		status                    int
		code                      string
	}{
		{"html form", "application/x-www-form-urlencoded", "", "accept=" + url.QueryEscape(api.SignupAccept()), http.StatusUnsupportedMediaType, "invalid_content_type"},
		{"another origin", "application/json", "https://elsewhere.example", string(current), http.StatusForbidden, "origin_mismatch"},
		{"old list", "application/json", "", `{"accept":"terms:2020-01-01,privacy:1"}`, http.StatusBadRequest, "acceptance_outdated"},
		{"garbled body", "application/json", "", `{`, http.StatusBadRequest, "invalid_request"},
		{"the page", "application/json; charset=utf-8", "", string(current), http.StatusOK, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/portal/auth/signup/acceptance", strings.NewReader(c.body))
			req.Header.Set("Content-Type", c.ctype)
			if c.origin != "" {
				req.Header.Set("Origin", c.origin)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != c.status {
				t.Fatalf("status=%d body=%s, want %d", resp.StatusCode, readAll(resp), c.status)
			}
			ck := cookieNamed(resp, "sbci_signup")
			if c.code != "" {
				assertCode(t, resp, c.code)
				if ck != nil {
					t.Fatal("a refused request set the nonce cookie")
				}
				return
			}
			var out struct {
				AcceptNonce string `json:"accept_nonce"`
				ExpiresIn   int    `json:"expires_in"`
			}
			decode(t, resp, &out)
			if ck == nil || ck.Value == "" || ck.Value != out.AcceptNonce || out.ExpiresIn != 600 {
				t.Fatalf("cookie=%+v body=%+v, want the body's nonce in the cookie, 600s", ck, out)
			}
			if !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.MaxAge != 600 || ck.Path != "/" {
				t.Fatalf("cookie attributes = %+v, want HttpOnly, SameSite=Strict, Max-Age 600, Path /", ck)
			}
		})
	}
}

// TestSignupAcceptanceDarkWithTheStart: the nonce route answers what the
// start answers while browser sign-in is off (here, the dev-auth stub).
func TestSignupAcceptanceDarkWithTheStart(t *testing.T) {
	h := newHarness(t)
	body, _ := json.Marshal(map[string]string{"accept": api.SignupAccept()})
	resp, err := http.Post(h.srv.URL+"/portal/auth/signup/acceptance", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("status=%d, want 501 while browser sign-in is dark", resp.StatusCode)
	}
}
