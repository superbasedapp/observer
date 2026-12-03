package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudclient"
	"github.com/marmutapp/superbased-observer/internal/cloudcred"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/api"
	"github.com/marmutapp/superbased-observer/internal/cloudsignin"
)

// renew_test.go covers POST /v1/auth/renew (renew.go, store/renew.go,
// connectflow/renew.go; RELAY-LT-1, docs/security.md CLOUD-RENEW-1) over
// PostgreSQL with the server bound to the sbci_api role: a browser-connected
// machine renews its expired token through its device key, and every refusal
// the brief names is refused, audited and told apart.

// renewed is the renewal's 200 body.
type renewed struct {
	Token            string `json:"api_token"`
	AccountID        string `json:"account_id"`
	DeviceID         string `json:"device_id"`
	Thumbprint       string `json:"thumbprint"`
	ExpiresAt        string `json:"expires_at"`
	Renewable        bool   `json:"renewable"`
	RenewIdleSeconds int64  `json:"renew_idle_seconds"`
}

// connectNotNow signs a fresh machine in through the connect flow's "Not
// now" (signed in, connected nowhere: the live RELAY-LT-1 path) and returns
// the signed-in device and the portal session that approved it.
func connectNotNow(t *testing.T, h orgsHarness, subject string) (*testClient, *portalClient, connectPolled) {
	t.Helper()
	pc := h.portalLogin(t, subject)
	m := newConnectMachine(t, h)
	c := m.create("")
	if resp := approveConnect(t, pc, c.RequestID, map[string]string{"target_org_id": ""}); resp.StatusCode != http.StatusOK {
		t.Fatalf("not now status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	p := m.poll(c.RequestID)
	if p.SignIn == nil {
		t.Fatalf("not now delivered no sign-in: %+v", p)
	}
	return m.device(p), pc, p
}

// renew is POST /v1/auth/renew as c (its token, its key).
func renew(c *testClient) *http.Response {
	c.t.Helper()
	return c.do(c.signedReq("POST", "/v1/auth/renew", nil))
}

// expireTokens backdates every live token of the account by ago.
func expireTokens(t *testing.T, h orgsHarness, accountID string, ago time.Duration) {
	t.Helper()
	if _, err := h.pool.Exec(context.Background(),
		`UPDATE api_tokens SET expires_at = now() - $2::interval WHERE account_id = $1::uuid`,
		accountID, ago.String()); err != nil {
		t.Fatalf("expire tokens: %v", err)
	}
}

// liveTokens counts the device's unrevoked tokens.
func liveTokens(t *testing.T, h orgsHarness, deviceID string) int {
	t.Helper()
	return countRows(t, h, `SELECT count(*) FROM api_tokens WHERE device_id = $1::uuid AND revoked_at IS NULL`, deviceID)
}

func auditCount(t *testing.T, h orgsHarness, event string) int {
	t.Helper()
	return countRows(t, h, `SELECT count(*) FROM security_audit_events WHERE event_type = $1`, event)
}

// TestRenewExpiredBrowserSignIn is the live case: a "Not now" sign-in, an
// hour later, renews itself through the device key; the fresh token works,
// carries the renewal terms, and is itself renewable.
func TestRenewExpiredBrowserSignIn(t *testing.T) {
	h := newPlaneHarness(t, api.PersonalPlaneServing)
	dev, _, p := connectNotNow(t, h, "renew-alice")

	// The delivered sign-in tells the machine it renews, and for how long.
	if !p.SignIn.Renewable || p.SignIn.RenewIdleSeconds != int64((30*24*time.Hour)/time.Second) {
		t.Fatalf("delivered sign-in carries no renewal terms: %+v", p.SignIn)
	}
	expireTokens(t, h, p.SignIn.AccountID, time.Hour)
	if resp := dev.do(dev.signedReq("GET", "/v1/devices", nil)); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired token: status=%d, want 401", resp.StatusCode)
	}

	resp := renew(dev)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("renew status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	var r renewed
	decode(t, resp, &r)
	if r.Token == "" || r.Token == dev.token || r.DeviceID != p.SignIn.DeviceID || r.AccountID != p.SignIn.AccountID ||
		!r.Renewable || r.RenewIdleSeconds != int64((30*24*time.Hour)/time.Second) {
		t.Fatalf("renewal = %+v", r)
	}
	exp, err := time.Parse(time.RFC3339, r.ExpiresAt)
	if err != nil || time.Until(exp) < 50*time.Minute || time.Until(exp) > 70*time.Minute {
		t.Fatalf("renewed expiry %q is not the exchange's one-hour lifetime", r.ExpiresAt)
	}
	old := dev.token
	dev.token = r.Token
	if resp := dev.do(dev.signedReq("GET", "/v1/devices", nil)); resp.StatusCode != http.StatusOK {
		t.Fatalf("renewed token: status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	if n := auditCount(t, h, "device_token_renewed"); n != 1 {
		t.Fatalf("device_token_renewed rows = %d", n)
	}

	// The same presented token again inside the grace (a lost response, or a
	// second process on the machine): a fresh token, audited as a repeat.
	dev.token = old
	resp = renew(dev)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("repeat inside the grace: status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	var r2 renewed
	decode(t, resp, &r2)
	// The repeat supersedes the first successor: the chain keeps ONE live
	// token (review M1), so the first renewal's token no longer works.
	dev.token = r.Token
	if resp := dev.do(dev.signedReq("GET", "/v1/devices", nil)); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("superseded successor still works: status=%d", resp.StatusCode)
	}
	if n := liveTokens(t, h, p.SignIn.DeviceID); n != 1 {
		t.Fatalf("live tokens on the device after a repeat = %d, want 1", n)
	}
	dev.token = old
	if n := auditCount(t, h, "device_token_renewed_repeat"); n != 1 {
		t.Fatalf("device_token_renewed_repeat rows = %d", n)
	}
	// Past the grace, the consumed token renews nothing.
	if _, err := h.pool.Exec(context.Background(),
		`UPDATE api_tokens SET renewed_at = now() - interval '1 hour' WHERE renewed_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	resp = renew(dev)
	if resp.StatusCode != http.StatusConflict || errCode(t, resp) != "token_already_renewed" {
		t.Fatalf("renewed token past the grace: want 409 token_already_renewed")
	}

	// The live successor is itself renewable (the chain continues).
	dev.token = r2.Token
	expireTokens(t, h, p.SignIn.AccountID, time.Minute)
	if resp := renew(dev); resp.StatusCode != http.StatusOK {
		t.Fatalf("second link of the chain: status=%d body=%s", resp.StatusCode, readAll(resp))
	}
}

// TestRenewNeedsTheDeviceProof: an expired token alone, or with another
// key's proof, or with a replayed proof, renews nothing.
func TestRenewNeedsTheDeviceProof(t *testing.T) {
	h := newPlaneHarness(t, api.PersonalPlaneServing)
	dev, _, p := connectNotNow(t, h, "renew-bob")
	expireTokens(t, h, p.SignIn.AccountID, time.Hour)

	req, _ := http.NewRequest("POST", dev.base+"/v1/auth/renew", nil)
	req.Header.Set("Authorization", "Bearer "+dev.token)
	if resp := dev.do(req); resp.StatusCode != http.StatusUnauthorized || errCode(t, resp) != "renewal_proof_failed" {
		t.Fatalf("token without a proof: want 401 renewal_proof_failed")
	}

	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	thief := *dev
	thief.priv = otherKey
	if resp := renew(&thief); resp.StatusCode != http.StatusUnauthorized || errCode(t, resp) != "renewal_proof_failed" {
		t.Fatalf("another key's proof: want 401 renewal_proof_failed")
	}

	proof := dev.proof("POST", "/v1/auth/renew", nil, "renew-replay-jti")
	send := func() *http.Response {
		req, _ := http.NewRequest("POST", dev.base+"/v1/auth/renew", nil)
		req.Header.Set("Authorization", "Bearer "+dev.token)
		req.Header.Set("SBO-PoP", proof)
		return dev.do(req)
	}
	if resp := send(); resp.StatusCode != http.StatusOK {
		t.Fatalf("first use of the proof: status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	if resp := send(); resp.StatusCode != http.StatusUnauthorized || errCode(t, resp) != "renewal_proof_replayed" {
		t.Fatalf("replayed proof: want 401 renewal_proof_replayed")
	}

	unknown := *dev
	unknown.token = "not-a-token-this-cloud-minted"
	// An unknown token gets the failed proof's answer (review L1): an
	// unproven caller cannot tell a token this cloud knows from one it does
	// not.
	if resp := renew(&unknown); resp.StatusCode != http.StatusUnauthorized || errCode(t, resp) != "renewal_proof_failed" {
		t.Fatalf("unknown token: want 401 renewal_proof_failed")
	}
	// No bearer at all is its own code, which a node never keeps (L2).
	bare, _ := http.NewRequest("POST", dev.base+"/v1/auth/renew", nil)
	if resp := dev.do(bare); resp.StatusCode != http.StatusUnauthorized || errCode(t, resp) != "renewal_bearer_missing" {
		t.Fatalf("missing bearer: want 401 renewal_bearer_missing")
	}
	// Failed proofs are rate-limited per source (L1): the two failures from
	// this one source write one row into the account.
	for event, want := range map[string]int{
		"device_renew_pop_failed": 1, "device_renew_replay": 1, "device_renew_token_unknown": 1, "device_renew_bearer_missing": 1,
	} {
		if n := auditCount(t, h, event); n != want {
			t.Errorf("%s rows = %d, want %d", event, n, want)
		}
	}
}

// TestRenewRefusals: every refusal the brief names, each with its own code
// and audit row.
func TestRenewRefusals(t *testing.T) {
	h := newPlaneHarness(t, api.PersonalPlaneServing)

	t.Run("machine disconnected in the portal", func(t *testing.T) {
		dev, pc, p := connectNotNow(t, h, "renew-revoked")
		expireTokens(t, h, p.SignIn.AccountID, time.Hour)
		if resp := pc.mutate("DELETE", "/portal/api/devices/"+p.SignIn.DeviceID, nil, pc.csrf); resp.StatusCode != http.StatusOK {
			t.Fatalf("portal revoke: status=%d body=%s", resp.StatusCode, readAll(resp))
		}
		if resp := renew(dev); resp.StatusCode != http.StatusForbidden || errCode(t, resp) != "device_revoked" {
			t.Fatalf("want 403 device_revoked")
		}
	})

	t.Run("idle past the limit", func(t *testing.T) {
		dev, _, p := connectNotNow(t, h, "renew-idle")
		expireTokens(t, h, p.SignIn.AccountID, 31*24*time.Hour)
		if resp := renew(dev); resp.StatusCode != http.StatusForbidden || errCode(t, resp) != "renewal_idle_expired" {
			t.Fatalf("want 403 renewal_idle_expired")
		}
	})

	t.Run("signed out", func(t *testing.T) {
		dev, _, _ := connectNotNow(t, h, "renew-logout")
		if resp := dev.do(dev.signedReq("POST", "/v1/logout", nil)); resp.StatusCode != http.StatusOK {
			t.Fatalf("logout: status=%d", resp.StatusCode)
		}
		if resp := renew(dev); resp.StatusCode != http.StatusForbidden || errCode(t, resp) != "sign_in_revoked" {
			t.Fatalf("want 403 sign_in_revoked")
		}
	})

	t.Run("account suspended", func(t *testing.T) {
		dev, _, p := connectNotNow(t, h, "renew-suspended")
		if _, err := h.pool.Exec(context.Background(),
			`UPDATE accounts SET status = 'suspended' WHERE account_id = $1::uuid`, p.SignIn.AccountID); err != nil {
			t.Fatal(err)
		}
		if resp := renew(dev); resp.StatusCode != http.StatusForbidden || errCode(t, resp) != "account_suspended" {
			t.Fatalf("want 403 account_suspended")
		}
	})

	t.Run("account closed", func(t *testing.T) {
		dev, _, p := connectNotNow(t, h, "renew-closed")
		if _, err := h.pool.Exec(context.Background(),
			`UPDATE accounts SET status = 'closed' WHERE account_id = $1::uuid`, p.SignIn.AccountID); err != nil {
			t.Fatal(err)
		}
		if resp := renew(dev); resp.StatusCode != http.StatusForbidden || errCode(t, resp) != "account_closed" {
			t.Fatalf("want 403 account_closed")
		}
	})

	t.Run("a WorkOS-exchanged token is not renewed here", func(t *testing.T) {
		c := h.login(t, "renew-workos")
		if resp := renew(c); resp.StatusCode != http.StatusForbidden || errCode(t, resp) != "renewal_not_offered" {
			t.Fatalf("want 403 renewal_not_offered")
		}
	})

	t.Run("a token delivered before 0164 is recognised through its connect request", func(t *testing.T) {
		dev, _, p := connectNotNow(t, h, "renew-legacy")
		if _, err := h.pool.Exec(context.Background(),
			`UPDATE api_tokens SET renewable = false WHERE account_id = $1::uuid`, p.SignIn.AccountID); err != nil {
			t.Fatal(err)
		}
		expireTokens(t, h, p.SignIn.AccountID, time.Hour)
		if resp := renew(dev); resp.StatusCode != http.StatusOK {
			t.Fatalf("legacy connect token: status=%d body=%s", resp.StatusCode, readAll(resp))
		}
	})

	for _, event := range []string{
		"device_renew_refused_device_revoked", "device_renew_refused_renewal_idle_expired",
		"device_renew_refused_sign_in_revoked", "device_renew_refused_account_suspended",
		"device_renew_refused_account_closed", "device_renew_refused_renewal_not_offered",
	} {
		if n := auditCount(t, h, event); n != 1 {
			t.Errorf("%s rows = %d, want 1", event, n)
		}
	}
}

// TestRenewOffAndRateLimited: the operator switch answers 503 and stops
// advertising renewal; the per-device cap answers 429.
func TestRenewOffAndRateLimited(t *testing.T) {
	off := orgsHarness{harness: newHarnessWith(t, harnessSetup{opts: func(o *api.Options) {
		o.TenantDomain = orgsTenantDomain
		o.PersonalPlane = api.PersonalPlaneServing
		o.DeviceRenewOff = true
	}})}
	off.pool = off.store.Pool()
	dev, _, _ := connectNotNow(t, off, "renew-off")
	if resp := renew(dev); resp.StatusCode != http.StatusServiceUnavailable || errCode(t, resp) != "renewal_unavailable" {
		t.Fatalf("renewal off: want 503 renewal_unavailable")
	}

	limited := orgsHarness{harness: newHarnessWith(t, harnessSetup{opts: func(o *api.Options) {
		o.TenantDomain = orgsTenantDomain
		o.PersonalPlane = api.PersonalPlaneServing
		o.RateLimit = &api.RateLimitConfig{RenewPerWindow: 1}
	}})}
	limited.pool = limited.store.Pool()
	dev2, _, p2 := connectNotNow(t, limited, "renew-limited")
	expireTokens(t, limited, p2.SignIn.AccountID, time.Hour)
	if resp := renew(dev2); resp.StatusCode != http.StatusOK {
		t.Fatalf("first renewal: status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	if resp := renew(dev2); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second renewal inside the window: status=%d, want 429", resp.StatusCode)
	}
	if n := auditCount(t, limited, "device_renew_rate_limited"); n != 1 {
		t.Fatalf("device_renew_rate_limited rows = %d", n)
	}
}

// TestCloudClientRenewsThroughTheRealServer is the live RELAY-LT-1 path end
// to end with the REAL node client: a "Not now" connect sign-in with no WorkOS
// identity, an hour later, heals its own authenticated call through POST
// /v1/auth/renew; after the machine is disconnected in the portal, a fresh
// process gets exactly that reason, never "run observer cloud login".
func TestCloudClientRenewsThroughTheRealServer(t *testing.T) {
	h := orgsHarness{harness: newHarnessWith(t, harnessSetup{opts: func(o *api.Options) {
		o.TenantDomain = orgsTenantDomain
		o.PersonalPlane = api.PersonalPlaneServing
		o.PortalBaseURL = o.ExternalBaseURL
	}})}
	h.pool = h.store.Pool()
	pc := h.portalLogin(t, "renew-interop")

	cred := cloudcred.Open(t.TempDir(), nil)
	newClient := func() *cloudclient.Client {
		cl, err := cloudclient.New(cloudclient.Options{
			BaseURL: h.srv.URL, Cred: cred, HTTPClient: h.srv.Client(),
			// The production broker on a browser-connected machine: no
			// WorkOS identity to re-exchange.
			Broker: &cloudclient.StubBroker{Err: cloudclient.ErrNoIdentity},
		})
		if err != nil {
			t.Fatalf("cloudclient.New: %v", err)
		}
		return cl
	}
	cl := newClient()
	ctx := context.Background()
	req, err := cl.CreateConnectRequest(ctx, cloudclient.ConnectRequestInput{MachineName: "relay-box", OS: "linux", Arch: "amd64", ObserverVersion: "1.48.0"})
	if err != nil {
		t.Fatalf("CreateConnectRequest: %v", err)
	}
	if resp := approveConnect(t, pc, req.RequestID, map[string]string{"target_org_id": ""}); resp.StatusCode != http.StatusOK {
		t.Fatalf("not now status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	st, err := cl.PollConnectRequest(ctx, req.RequestID)
	if err != nil || !st.SignedIn {
		t.Fatalf("poll = %+v, %v", st, err)
	}
	rec, ok := cl.SignInRecord()
	if !ok || rec.Kind != cloudsignin.KindBrowserConnect || !rec.Renewable || rec.RenewIdleSeconds != int64((30*24*time.Hour)/time.Second) {
		t.Fatalf("record after connect = %+v %v", rec, ok)
	}
	before, _ := cred.LoadAPIToken()

	// An hour later.
	expireTokens(t, h, pc.accountID, time.Hour)
	if _, err := cl.Results(ctx, ""); err != nil {
		t.Fatalf("Results after expiry (should renew and re-send): %v", err)
	}
	after, _ := cred.LoadAPIToken()
	if after == "" || after == before {
		t.Fatal("the renewal did not store a fresh token")
	}
	if n := auditCount(t, h, "device_token_renewed"); n != 1 {
		t.Fatalf("device_token_renewed rows = %d", n)
	}

	// Disconnected in the portal, then expired: a fresh process is told so.
	var devs struct {
		Devices []struct {
			ID string `json:"id"`
		} `json:"devices"`
	}
	decode(t, pc.get("/portal/api/devices"), &devs)
	if len(devs.Devices) != 1 {
		t.Fatalf("devices = %+v", devs)
	}
	if resp := pc.mutate("DELETE", "/portal/api/devices/"+devs.Devices[0].ID, nil, pc.csrf); resp.StatusCode != http.StatusOK {
		t.Fatalf("portal revoke: status=%d", resp.StatusCode)
	}
	expireTokens(t, h, pc.accountID, time.Hour)
	_, err = newClient().Results(ctx, "")
	var ended *cloudclient.SignInEndedError
	if !errors.As(err, &ended) || ended.Reason != cloudsignin.EndedMachineDisconnected || !errors.Is(err, cloudclient.ErrSignInExpired) {
		t.Fatalf("after disconnect: %v", err)
	}
	if strings.Contains(err.Error(), "cloud login") {
		t.Fatalf("a browser-connected machine was told to run observer cloud login: %v", err)
	}
}

// TestRenewSignOutEndsTheChain (review M1): two holders of the device key
// renew one token inside the grace, so the chain forks for a moment; the
// repeat supersedes the first successor, and a sign-out with the surviving
// token ends the whole chain, so neither the original token nor any
// successor can renew past it.
func TestRenewSignOutEndsTheChain(t *testing.T) {
	h := newPlaneHarness(t, api.PersonalPlaneServing)
	dev, _, p := connectNotNow(t, h, "renew-fork")
	expireTokens(t, h, p.SignIn.AccountID, time.Hour)
	orig := dev.token

	first := func() renewed {
		t.Helper()
		resp := renew(dev)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("renew: status=%d body=%s", resp.StatusCode, readAll(resp))
		}
		var r renewed
		decode(t, resp, &r)
		return r
	}
	t1 := first() // holder A
	t2 := first() // holder B, the same token inside the grace
	if n := liveTokens(t, h, p.SignIn.DeviceID); n != 1 {
		t.Fatalf("live tokens after the repeat = %d, want 1 (no forked chain)", n)
	}
	// Holder A's superseded token is "already renewed" past the grace, never
	// a second live chain.
	if _, err := h.pool.Exec(context.Background(),
		`UPDATE api_tokens SET renewed_at = now() - interval '1 hour' WHERE renewed_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	dev.token = t1.Token
	if resp := renew(dev); resp.StatusCode != http.StatusConflict || errCode(t, resp) != "token_already_renewed" {
		t.Fatalf("superseded successor past the grace: want 409 token_already_renewed")
	}
	if _, err := h.pool.Exec(context.Background(),
		`UPDATE api_tokens SET renewed_at = now() WHERE renewed_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}

	// Sign out with the live token.
	dev.token = t2.Token
	if resp := dev.do(dev.signedReq("POST", "/v1/logout", nil)); resp.StatusCode != http.StatusOK {
		t.Fatalf("logout: status=%d", resp.StatusCode)
	}
	if n := liveTokens(t, h, p.SignIn.DeviceID); n != 0 {
		t.Fatalf("live tokens after the sign-out = %d, want 0", n)
	}
	// Inside the grace, the original token's successor was signed out: no
	// repeat brings the chain back.
	for name, tok := range map[string]string{"original": orig, "superseded": t1.Token, "signed out": t2.Token} {
		dev.token = tok
		resp := renew(dev)
		if code := errCode(t, resp); resp.StatusCode == http.StatusOK || (code != "sign_in_revoked" && code != "token_already_renewed") {
			t.Fatalf("%s token after the sign-out: status=%d code=%q, want a refusal", name, resp.StatusCode, code)
		}
	}
	dev.token = orig
	if resp := renew(dev); errCode(t, resp) != "sign_in_revoked" {
		t.Fatalf("original token after the sign-out: want sign_in_revoked")
	}
	if n := liveTokens(t, h, p.SignIn.DeviceID); n != 0 {
		t.Fatalf("a refused renewal minted a token: live = %d", n)
	}
}
