package cloudclient

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudcred"
	"github.com/marmutapp/superbased-observer/internal/cloudsignin"
)

// renew_test.go covers the node half of the browser-connected sign-in's
// renewal (renew.go; RELAY-LT-1): the self-heal renews through the device key
// when there is no WorkOS identity, keeps WorkOS first where it exists,
// records why a sign-in ended, never tells a browser-connected machine to run
// `observer cloud login`, and copes with parallel processes.

// renewServer is the authenticated results route (scripted) plus the renewal
// route (scripted), with the renewal's proof verified like the hosted side.
type renewServer struct {
	t *testing.T
	c *Client // set after the client exists, for the proof's thumbprint

	mu         sync.Mutex
	authed     []string // bearers seen on /v1/results
	authScript []func(w http.ResponseWriter, bearer string)
	renews     []string // bearers seen on /v1/auth/renew
	renewStep  func(w http.ResponseWriter, n int)
	exchanges  int
}

func (s *renewServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/nonce", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, nonceResponse{Nonce: "n", ExpiresAt: "2099-01-01T00:00:00Z"})
	})
	mux.HandleFunc("/v1/auth/exchange", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		s.exchanges++
		s.mu.Unlock()
		writeJSON(w, exchangeResponse{APIToken: "tok-workos", ExpiresAt: "2099-01-01T00:00:00Z", DeviceID: "dev-1"})
	})
	mux.HandleFunc("/v1/results", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		i := len(s.authed)
		s.authed = append(s.authed, bearerOf(r))
		if i >= len(s.authScript) {
			i = len(s.authScript) - 1
		}
		step := s.authScript[i]
		s.mu.Unlock()
		step(w, bearerOf(r))
	})
	if s.renewStep != nil {
		mux.HandleFunc("POST /v1/auth/renew", func(w http.ResponseWriter, r *http.Request) {
			verifyProof(s.t, r, s.c.DeviceThumbprint(), bearerOf(r), nil)
			s.mu.Lock()
			s.renews = append(s.renews, bearerOf(r))
			n := len(s.renews)
			s.mu.Unlock()
			s.renewStep(w, n)
		})
	}
	return mux
}

func (s *renewServer) counts() (authed, renews, exchanges int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.authed), len(s.renews), s.exchanges
}

// rejectThenOK rejects the expired token once, then accepts.
func rejectThenOK() []func(http.ResponseWriter, string) {
	return []func(http.ResponseWriter, string){
		func(w http.ResponseWriter, _ string) { respondTokenRejected(w) },
		func(w http.ResponseWriter, _ string) { respondResultsOK(w) },
	}
}

func renewOK(w http.ResponseWriter, n int) {
	writeJSON(w, renewResponse{
		APIToken: "tok-renewed-" + string(rune('0'+n)), ExpiresAt: "2027-01-01T01:00:00Z", DeviceID: "dev-1",
		Renewable: true, RenewIdleSeconds: 2592000,
	})
}

func renewRefuse(status int, code string) func(http.ResponseWriter, int) {
	return func(w http.ResponseWriter, _ int) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"refused","code":"` + code + `"}`))
	}
}

// newRenewClient is a browser-connected machine (record kind
// browser_connect, renewable) holding the expired token tok-0, with broker.
func newRenewClient(t *testing.T, s *renewServer, broker CloudIdentityBroker, rec *cloudsignin.Record) (*Client, cloudcred.Store) {
	t.Helper()
	srv := startServer(t, s.handler())
	c, cred := newHealClient(t, srv.URL, broker)
	s.c = c
	if rec != nil {
		// A record is bound to the token beside it (review M3); a caller that
		// set no fingerprint means the stored token tok-0.
		if rec.TokenFP == "" {
			rec.TokenFP = cloudsignin.TokenFingerprint("tok-0")
		}
		raw, err := cloudsignin.Encode(*rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := cred.(cloudcred.SignInRecordStore).SaveSignInRecord(raw); err != nil {
			t.Fatalf("seed record: %v", err)
		}
	}
	return c, cred
}

func browserRecord() *cloudsignin.Record {
	return &cloudsignin.Record{
		Kind: cloudsignin.KindBrowserConnect, Renewable: true, RenewIdleSeconds: 2592000,
		ExpiresAt: time.Unix(1_800_000_000, 0).Add(-time.Hour).UTC(),
	}
}

// TestHealRenewsABrowserConnectedSignIn is the live RELAY-LT-1 case: no
// WorkOS identity, an expired token, and the self-heal renews through the
// device key, stores the fresh token and its terms, and re-sends once.
func TestHealRenewsABrowserConnectedSignIn(t *testing.T) {
	for _, tc := range []struct {
		name   string
		broker CloudIdentityBroker
	}{
		{"a WorkOS broker with no identity (production)", &StubBroker{Err: ErrNoIdentity}},
		{"no broker configured", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &renewServer{t: t, authScript: rejectThenOK(), renewStep: renewOK}
			healed := 0
			c, cred := newRenewClient(t, s, tc.broker, browserRecord())
			c.onHealed = func() { healed++ }
			if _, err := c.Results(context.Background(), ""); err != nil {
				t.Fatalf("Results: %v", err)
			}
			authed, renews, exchanges := s.counts()
			if authed != 2 || renews != 1 || exchanges != 0 || healed != 1 {
				t.Fatalf("authed=%d renews=%d exchanges=%d healed=%d", authed, renews, exchanges, healed)
			}
			if s.renews[0] != "tok-0" || s.authed[1] != "tok-renewed-1" {
				t.Fatalf("renewal bearer %q, retry bearer %q", s.renews[0], s.authed[1])
			}
			if tok, _ := cred.LoadAPIToken(); tok != "tok-renewed-1" {
				t.Fatalf("stored token = %q", tok)
			}
			rec, ok := c.SignInRecord()
			if !ok || rec.Kind != cloudsignin.KindBrowserConnect || !rec.Renewable || rec.Ended != cloudsignin.EndedNone ||
				!rec.ExpiresAt.Equal(time.Date(2027, 1, 1, 1, 0, 0, 0, time.UTC)) {
				t.Fatalf("record = %+v, %v", rec, ok)
			}
		})
	}
}

// TestHealKeepsWorkOSFirst: a WorkOS sign-in (or one with no record) with a
// WorkOS identity re-exchanges and never asks for a renewal.
func TestHealKeepsWorkOSFirst(t *testing.T) {
	s := &renewServer{t: t, authScript: rejectThenOK(), renewStep: renewOK}
	c, cred := newRenewClient(t, s, &StubBroker{Token: "workos"}, &cloudsignin.Record{Kind: cloudsignin.KindWorkOS})
	if _, err := c.Results(context.Background(), ""); err != nil {
		t.Fatalf("Results: %v", err)
	}
	if _, renews, exchanges := s.counts(); renews != 0 || exchanges != 1 {
		t.Fatalf("renews=%d exchanges=%d, want 0 and 1", renews, exchanges)
	}
	if tok, _ := cred.LoadAPIToken(); tok != "tok-workos" {
		t.Fatalf("stored token = %q", tok)
	}
}

// TestHealRenewalRefusals: each definitive refusal ends the sign-in with its
// own reason, is recorded so the next process fails fast without asking, and
// never says `observer cloud login` to a browser-connected machine.
func TestHealRenewalRefusals(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
		want   cloudsignin.Ended
		kept   bool
		text   string
	}{
		{http.StatusForbidden, "device_revoked", cloudsignin.EndedMachineDisconnected, true, "disconnected"},
		{http.StatusForbidden, "account_suspended", cloudsignin.EndedAccountSuspended, true, "suspended"},
		{http.StatusForbidden, "account_closed", cloudsignin.EndedAccountClosed, true, "closed"},
		{http.StatusForbidden, "renewal_idle_expired", cloudsignin.EndedIdle, true, "idle limit"},
		{http.StatusForbidden, "sign_in_revoked", cloudsignin.EndedSignedOut, true, "revoked"},
		{http.StatusForbidden, "renewal_not_offered", cloudsignin.EndedNotRenewable, true, "does not renew"},
		{http.StatusUnauthorized, "renewal_token_unknown", cloudsignin.EndedSignedOut, true, "revoked"},
		// A cloud released before renewal: told, never recorded (a roll fixes it).
		{http.StatusNotFound, "", cloudsignin.EndedNotRenewable, false, "does not renew"},
	} {
		t.Run(tc.code+"/"+http.StatusText(tc.status), func(t *testing.T) {
			s := &renewServer{t: t, authScript: []func(http.ResponseWriter, string){func(w http.ResponseWriter, _ string) { respondTokenRejected(w) }}, renewStep: renewRefuse(tc.status, tc.code)}
			c, cred := newRenewClient(t, s, &StubBroker{Err: ErrNoIdentity}, browserRecord())
			_, err := c.Results(context.Background(), "")
			var ended *SignInEndedError
			if !errors.As(err, &ended) || ended.Reason != tc.want || !errors.Is(err, ErrSignInExpired) {
				t.Fatalf("Results err = %v, want a SignInEndedError %q that is ErrSignInExpired", err, tc.want)
			}
			if msg := err.Error(); strings.Contains(msg, "cloud login") || !strings.Contains(msg, tc.text) || !strings.Contains(msg, "observer connect") {
				t.Fatalf("message %q: must name the reason and observer connect, never observer cloud login", msg)
			}
			var apiErr *APIError
			if errors.As(err, &apiErr) {
				t.Fatalf("the refusal must not read as an HTTP rejection of the item: %v", apiErr)
			}
			if tok, _ := cred.LoadAPIToken(); tok != "tok-0" {
				t.Fatalf("a refused renewal changed the stored token to %q", tok)
			}

			// A later process (a fresh client on the same store).
			c2, err2 := New(Options{
				BaseURL: c.baseURL, Cred: cred, Broker: &StubBroker{Err: ErrNoIdentity},
				Clock: c.clock, MaxRetries: 1, Backoff: func(int) time.Duration { return 0 },
			})
			if err2 != nil {
				t.Fatal(err2)
			}
			s.c = c2
			if _, err := c2.Results(context.Background(), ""); !errors.As(err, &ended) || ended.Reason != tc.want {
				t.Fatalf("later process: %v", err)
			}
			_, renews, _ := s.counts()
			wantRenews := 1
			if !tc.kept {
				wantRenews = 2
			}
			if renews != wantRenews {
				t.Fatalf("renewal calls = %d, want %d (a kept reason is never asked again)", renews, wantRenews)
			}
		})
	}
}

// TestHealUsesAnotherProcessesRenewal: two Observer processes on one machine
// race the same expiry. When the stored token already changed, the heal
// re-sends with it; when the cloud says the token was already renewed, it
// waits for the other process to store the fresh one.
func TestHealUsesAnotherProcessesRenewal(t *testing.T) {
	t.Run("the stored token changed before the heal", func(t *testing.T) {
		var cred cloudcred.Store
		s := &renewServer{t: t, renewStep: renewOK}
		s.authScript = []func(http.ResponseWriter, string){
			func(w http.ResponseWriter, _ string) {
				_ = cred.SaveAPIToken("tok-other")
				respondTokenRejected(w)
			},
			func(w http.ResponseWriter, _ string) { respondResultsOK(w) },
		}
		var c *Client
		c, cred = newRenewClient(t, s, &StubBroker{Err: ErrNoIdentity}, browserRecord())
		if _, err := c.Results(context.Background(), ""); err != nil {
			t.Fatalf("Results: %v", err)
		}
		if _, renews, _ := s.counts(); renews != 0 || s.authed[1] != "tok-other" {
			t.Fatalf("renews=%d retry bearer=%q", renews, s.authed[1])
		}
	})
	t.Run("the cloud says it was already renewed", func(t *testing.T) {
		var cred cloudcred.Store
		s := &renewServer{t: t, authScript: rejectThenOK()}
		s.renewStep = func(w http.ResponseWriter, _ int) {
			go func() {
				time.Sleep(300 * time.Millisecond)
				_ = cred.SaveAPIToken("tok-other")
			}()
			renewRefuse(http.StatusConflict, "token_already_renewed")(w, 0)
		}
		var c *Client
		c, cred = newRenewClient(t, s, &StubBroker{Err: ErrNoIdentity}, browserRecord())
		if _, err := c.Results(context.Background(), ""); err != nil {
			t.Fatalf("Results: %v", err)
		}
		if s.authed[1] != "tok-other" {
			t.Fatalf("retry bearer = %q", s.authed[1])
		}
		if rec, _ := c.SignInRecord(); rec.Ended != cloudsignin.EndedNone {
			t.Fatalf("a lost race ended the sign-in: %+v", rec)
		}
	})
}

// TestHealTransientRenewalFailureIsNotRecorded: a 5xx (or the operator's
// switch, 503) reports an expired sign-in for this process but records
// nothing, so the next process tries again.
func TestHealTransientRenewalFailureIsNotRecorded(t *testing.T) {
	s := &renewServer{t: t, authScript: rejectThenOK(), renewStep: renewRefuse(http.StatusServiceUnavailable, "renewal_unavailable")}
	c, _ := newRenewClient(t, s, &StubBroker{Err: ErrNoIdentity}, browserRecord())
	_, err := c.Results(context.Background(), "")
	var ended *SignInEndedError
	if !errors.As(err, &ended) || ended.Reason != cloudsignin.EndedNone || !errors.Is(err, ErrSignInExpired) {
		t.Fatalf("err = %v", err)
	}
	if rec, _ := c.SignInRecord(); rec.Ended != cloudsignin.EndedNone {
		t.Fatalf("a transient failure was recorded: %+v", rec)
	}
}

// TestSignInRecordWrittenAtEverySignIn: an exchange records its broker's kind
// (the stub is --dev-token), and the connect poll records a browser-connected
// sign-in with the renewal terms it carried.
func TestSignInRecordWrittenAtEverySignIn(t *testing.T) {
	s := &renewServer{t: t, authScript: rejectThenOK()}
	c, _ := newRenewClient(t, s, &StubBroker{Token: "dev"}, nil)
	if err := c.Exchange(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rec, ok := c.SignInRecord(); !ok || rec.Kind != cloudsignin.KindDevToken || rec.Renewable {
		t.Fatalf("exchange record = %+v %v", rec, ok)
	}

	cs := &connectTestServer{t: t, polls: []string{`{"status":"approved","target":null,"consent_receipt_id":"",` +
		`"sign_in":{"api_token":"tok-c","expires_at":"2027-01-01T00:00:00Z","device_id":"d","renewable":true,"renew_idle_seconds":2592000}}`}}
	cc, _ := newConnectTestClient(t, cs)
	if _, err := cc.CreateConnectRequest(context.Background(), ConnectRequestInput{}); err != nil {
		t.Fatal(err)
	}
	if _, err := cc.PollConnectRequest(context.Background(), "req-1"); err != nil {
		t.Fatal(err)
	}
	rec, ok := cc.SignInRecord()
	if !ok || rec.Kind != cloudsignin.KindBrowserConnect || !rec.Renewable || rec.RenewIdleSeconds != 2592000 ||
		!rec.ExpiresAt.Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("connect record = %+v %v", rec, ok)
	}

	// A cloud released before renewal sends no terms: recorded as not renewable.
	cs2 := &connectTestServer{t: t, polls: []string{`{"status":"approved","target":null,"consent_receipt_id":"",` +
		`"sign_in":{"api_token":"tok-c","expires_at":"2027-01-01T00:00:00Z","device_id":"d"}}`}}
	cc2, _ := newConnectTestClient(t, cs2)
	if _, err := cc2.CreateConnectRequest(context.Background(), ConnectRequestInput{}); err != nil {
		t.Fatal(err)
	}
	if _, err := cc2.PollConnectRequest(context.Background(), "req-1"); err != nil {
		t.Fatal(err)
	}
	if rec, _ := cc2.SignInRecord(); rec.Kind != cloudsignin.KindBrowserConnect || rec.Renewable {
		t.Fatalf("old-cloud connect record = %+v", rec)
	}
}

// TestClassifyRenewError is the renewRefusals table, one case per row, plus
// the transient fall-through.
func TestClassifyRenewError(t *testing.T) {
	apiErr := func(status int, code string) error {
		body := ""
		if code != "" {
			body = `{"code":"` + code + `"}`
		}
		return &APIError{StatusCode: status, Body: body}
	}
	for _, r := range renewRefusals {
		ended, keep, err := classifyRenewError(apiErr(r.status, r.code))
		if r.sentinel != nil {
			if !errors.Is(err, r.sentinel) {
				t.Errorf("%d %s: err = %v", r.status, r.code, err)
			}
			continue
		}
		if ended != r.ended || keep != r.keep || err != nil {
			t.Errorf("%d %s: ended=%q keep=%v err=%v", r.status, r.code, ended, keep, err)
		}
	}
	for _, e := range []error{
		apiErr(http.StatusInternalServerError, "internal"), apiErr(http.StatusForbidden, "something_new"),
		apiErr(http.StatusTooManyRequests, ""), errors.New("connection reset"),
		// An unknown token and a failed proof share one answer, and a missing
		// bearer has its own: none ends a sign-in (review L1, L2).
		apiErr(http.StatusUnauthorized, "renewal_proof_failed"), apiErr(http.StatusUnauthorized, "renewal_bearer_missing"),
	} {
		if ended, _, err := classifyRenewError(e); ended != cloudsignin.EndedNone || !errors.Is(err, errRenewTransient) {
			t.Errorf("%v: ended=%q err=%v, want transient", e, ended, err)
		}
	}
}

// TestHealBrowserConnectedNeverUsesLeftOverWorkOS (review M2): a machine
// that once ran `observer cloud login` and later connected from the browser
// renews through its device key; the WorkOS broker is never asked, so the
// machine can neither fail on a stale refresh nor switch accounts.
func TestHealBrowserConnectedNeverUsesLeftOverWorkOS(t *testing.T) {
	s := &renewServer{t: t, authScript: rejectThenOK(), renewStep: renewOK}
	c, cred := newRenewClient(t, s, &StubBroker{}, browserRecord())
	if err := cred.SaveWorkOSRefresh("left-over-refresh"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Results(context.Background(), ""); err != nil {
		t.Fatalf("heal: %v", err)
	}
	if _, renews, exchanges := s.counts(); renews != 1 || exchanges != 0 {
		t.Fatalf("renews=%d exchanges=%d, want the device-key renewal only", renews, exchanges)
	}
	if tok, _ := cred.LoadAPIToken(); !strings.HasPrefix(tok, "tok-renewed-") {
		t.Fatalf("stored token = %q", tok)
	}
}

// TestConnectDeliveryClearsWorkOSRefresh (review M2): a browser sign-in
// removes WorkOS material left from an earlier login and records a
// browser-connected sign-in bound to the delivered token.
func TestConnectDeliveryClearsWorkOSRefresh(t *testing.T) {
	s := &connectTestServer{t: t, polls: []string{`{"status":"approved","target":null,"consent_receipt_id":"","api_token":"tok"}`}}
	c, cred := newConnectTestClient(t, s)
	if err := cred.SaveWorkOSRefresh("left-over-refresh"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateConnectRequest(context.Background(), ConnectRequestInput{}); err != nil {
		t.Fatal(err)
	}
	if st, err := c.PollConnectRequest(context.Background(), "req-1"); err != nil || !st.SignedIn {
		t.Fatalf("poll = %+v, %v", st, err)
	}
	if _, err := cred.LoadWorkOSRefresh(); !errors.Is(err, cloudcred.ErrNotFound) {
		t.Fatalf("WorkOS refresh still stored after a browser sign-in: err=%v", err)
	}
	if rec, ok := c.SignInRecord(); !ok || rec.Kind != cloudsignin.KindBrowserConnect || !rec.BelongsTo("tok") {
		t.Fatalf("record = %+v ok=%v", rec, ok)
	}
}

// TestEndedRecordOfAnOldTokenDoesNotEndANewSignIn (review M3): an Ended
// record left from an earlier token (the write at the new sign-in failed, or
// an old token's refusal landed late) is not read as the new sign-in's, so
// the new chain still renews.
func TestEndedRecordOfAnOldTokenDoesNotEndANewSignIn(t *testing.T) {
	s := &renewServer{t: t, authScript: rejectThenOK(), renewStep: renewOK}
	stale := browserRecord()
	stale.Ended, stale.TokenFP = cloudsignin.EndedSignedOut, cloudsignin.TokenFingerprint("tok-old")
	c, _ := newRenewClient(t, s, nil, stale)
	if _, ok := c.SignInRecord(); ok {
		t.Fatal("a record of another token was read as this sign-in's")
	}
	if _, err := c.Results(context.Background(), ""); err != nil {
		t.Fatalf("heal: %v", err)
	}
	if _, renews, _ := s.counts(); renews != 1 {
		t.Fatalf("renews = %d, want 1 (the stale Ended must not fail fast)", renews)
	}
	if rec, ok := c.SignInRecord(); !ok || rec.Ended != cloudsignin.EndedNone {
		t.Fatalf("record after the renewal = %+v ok=%v", rec, ok)
	}
}

// TestEndSignInOnlyForTheStoredToken (review M3): a refusal for a token that
// is no longer the stored one records nothing.
func TestEndSignInOnlyForTheStoredToken(t *testing.T) {
	s := &renewServer{t: t, authScript: rejectThenOK(), renewStep: renewOK}
	c, _ := newRenewClient(t, s, nil, browserRecord())
	c.endSignIn(cloudsignin.EndedSignedOut, "tok-replaced-meanwhile")
	if rec, ok := c.SignInRecord(); !ok || rec.Ended != cloudsignin.EndedNone {
		t.Fatalf("a refusal of another token ended this sign-in: %+v ok=%v", rec, ok)
	}
	c.endSignIn(cloudsignin.EndedSignedOut, "tok-0")
	if rec, ok := c.SignInRecord(); !ok || rec.Ended != cloudsignin.EndedSignedOut {
		t.Fatalf("a refusal of the stored token was not recorded: %+v ok=%v", rec, ok)
	}
}
