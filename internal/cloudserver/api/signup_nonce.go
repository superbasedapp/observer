package api

// signup_nonce.go: the sign-up page's proof that it showed the documents
// (fork review CLD-3).
//
// A sign-up start (?accept=, signup.go) used to be enough on its own, so a
// crafted link (/portal/auth/workos/start?screen_hint=sign-up&accept=...)
// sent to someone recorded their acceptance of the Terms and the Privacy
// Policy without them ever seeing the page that names the documents. Now
// the sign-up page asks the server for a one-time acceptance nonce first:
//
//   - POST /portal/auth/signup/acceptance, with the current list as JSON,
//     sets the nonce in an HttpOnly, SameSite=Strict, 10-minute cookie and
//     returns the same nonce. A JSON body and the portal's Origin check keep
//     another site's form or script from asking for one in the browser.
//   - The start that carries ?accept= must also carry ?accept_nonce= equal
//     to that cookie. The start consumes the cookie whatever it decides.
//
// A link from elsewhere has neither: it cannot read the nonce, and its
// navigation does not carry a Strict cookie. The nonce proves the page made
// the request in this browser, not that the person read the documents; the
// page shows them, the account's audit records the acceptance, and what an
// agent may do in a browser is the guard's business, not this check's.

import (
	"crypto/subtle"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
)

const (
	// signupNonceCookieSecure is the production cookie name (the __Host-
	// prefix needs Secure, Path=/ and no Domain, as the session cookie's).
	signupNonceCookieSecure = "__Host-sbci-signup"
	// signupNonceCookieDev is the plain-http dev fallback.
	signupNonceCookieDev = "sbci_signup"
	// signupNonceMaxAge is how long the page's nonce stays usable: long
	// enough for the page's countdown and a slow click, short enough that
	// it is not a standing acceptance.
	signupNonceMaxAge = 600
	// signupNonceParam is the start route's nonce parameter.
	signupNonceParam = "accept_nonce"
)

// signupNonceCookieName returns the nonce cookie's name for this deployment.
func (s *Server) signupNonceCookieName() string {
	if s.portalSecureCookie {
		return signupNonceCookieSecure
	}
	return signupNonceCookieDev
}

// setSignupNonceCookie writes (maxAge > 0) or clears (maxAge < 0) the nonce
// cookie. SameSite=Strict: only a navigation the portal itself starts
// carries it, so a link from another site never does.
func (s *Server) setSignupNonceCookie(w http.ResponseWriter, raw string, maxAge int) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: HttpOnly and SameSite=Strict; Secure follows the deployment (always on with the __Host- name)
		Name:     s.signupNonceCookieName(),
		Value:    raw,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.portalSecureCookie,
		SameSite: http.SameSiteStrictMode,
	})
}

type signupAcceptanceRequest struct {
	// Accept is the documents' list the page showed (auth-config's
	// signup_accept).
	Accept string `json:"accept"`
}

type signupAcceptanceResponse struct {
	// AcceptNonce goes back on the start link as ?accept_nonce=.
	AcceptNonce string `json:"accept_nonce"`
	// ExpiresIn is the nonce's lifetime in seconds.
	ExpiresIn int `json:"expires_in"`
}

// handleSignupAcceptance issues the sign-up page's one-time acceptance
// nonce (POST /portal/auth/signup/acceptance). Public and per-IP capped like
// the start it precedes, and dark with it.
func (s *Server) handleSignupAcceptance(w http.ResponseWriter, r *http.Request) {
	if !s.portalWorkOSReady(w) {
		return
	}
	if !s.portalOriginAllowed(r.Header.Get("Origin")) {
		writeErr(w, http.StatusForbidden, "origin_mismatch", "cross-origin portal request refused")
		return
	}
	// A JSON body: an HTML form cannot send one, and a script on another
	// origin cannot without a preflight the portal never answers.
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeErr(w, http.StatusUnsupportedMediaType, "invalid_content_type", "send the acceptance as application/json")
		return
	}
	var req signupAcceptanceRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "the body must be {\"accept\": \"<documents list>\"}")
		return
	}
	if req.Accept != SignupAccept() {
		writeErr(w, http.StatusBadRequest, "acceptance_outdated",
			"accept must be the current documents' list ("+SignupAccept()+"): reload the sign-up page")
		return
	}
	raw, err := randomSecret()
	if err != nil {
		s.log.Error("cloudserver/api: signup nonce rand", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not start the sign-up")
		return
	}
	s.setSignupNonceCookie(w, raw, signupNonceMaxAge)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, signupAcceptanceResponse{AcceptNonce: raw, ExpiresIn: signupNonceMaxAge})
}

// signupNonceConfirmed reports whether a sign-up start's ?accept_nonce= is
// exactly one value equal to this browser's nonce cookie. The caller clears
// the cookie whatever this answers, so a nonce is used once.
func (s *Server) signupNonceConfirmed(r *http.Request, q url.Values) bool {
	vs := q[signupNonceParam]
	if len(vs) != 1 || vs[0] == "" {
		return false
	}
	c, err := r.Cookie(s.signupNonceCookieName())
	if err != nil || c.Value == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(vs[0]), []byte(c.Value)) == 1
}
