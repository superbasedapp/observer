package api_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/api"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// telemetrySigningInput mirrors api.telemetrySigningInput (unexported) and the
// node's telemetry egress byte-for-byte.
func telemetrySigningInput(nonce string, pub ed25519.PublicKey) []byte {
	return []byte("sbo-telemetry-exchange.v1\n" + nonce + "\n" + base64.RawURLEncoding.EncodeToString(pub))
}

type telemetryClient struct {
	*testClient
	installID string
}

// telemetryExchangeRaw runs nonce + exchange with the given signer and returns
// the raw response (no assertions).
func (h *harness) telemetryExchangeRaw(t *testing.T, pub ed25519.PublicKey, sign func(nonce string) []byte) *http.Response {
	t.Helper()
	return h.telemetryExchangeWith(t, pub, sign, false)
}

// telemetryExchangeWith is telemetryExchangeRaw with the no_create flag.
func (h *harness) telemetryExchangeWith(t *testing.T, pub ed25519.PublicKey, sign func(nonce string) []byte, noCreate bool) *http.Response {
	t.Helper()
	cl := h.srv.Client()
	resp, err := cl.Get(h.srv.URL + "/v1/auth/nonce")
	if err != nil {
		t.Fatalf("nonce: %v", err)
	}
	var nb struct{ Nonce string }
	decode(t, resp, &nb)
	req := map[string]any{
		"device_public_key": base64.RawURLEncoding.EncodeToString(pub),
		"nonce":             nb.Nonce,
		"signature":         base64.RawURLEncoding.EncodeToString(sign(nb.Nonce)),
	}
	if noCreate {
		req["no_create"] = true
	}
	body, _ := json.Marshal(req)
	resp, err = cl.Post(h.srv.URL+"/v1/telemetry/exchange", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("telemetry exchange: %v", err)
	}
	return resp
}

// telemetryLogin is the pseudonymous path: device key only, no broker identity.
func (h *harness) telemetryLogin(t *testing.T) *telemetryClient {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	resp := h.telemetryExchangeRaw(t, pub, func(n string) []byte { return ed25519.Sign(priv, telemetrySigningInput(n, pub)) })
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("telemetry exchange status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	var er struct {
		Token      string `json:"telemetry_token"`
		InstallID  string `json:"install_id"`
		Thumbprint string `json:"thumbprint"`
		Tier       string `json:"tier"`
	}
	decode(t, resp, &er)
	if er.InstallID != store.TelemetryInstallID(store.Thumbprint(pub)) || er.Tier != contract.TierBaseline {
		t.Fatalf("exchange = %+v; want derived install id at baseline", er)
	}
	c := &testClient{t: t, base: h.srv.URL, http: h.srv.Client(), priv: priv, pub: pub, token: er.Token, thumbprint: er.Thumbprint}
	return &telemetryClient{testClient: c, installID: er.InstallID}
}

// goldenBody returns the contract's golden batch re-keyed to install, gzipped.
func goldenBody(t *testing.T, installID, batch string, mutate func(*contract.Envelope)) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "telemetry", "contract", "golden", "sample_batch.json.gz"))
	if err != nil {
		t.Fatalf("open golden: %v", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip: %v", err)
	}
	var env contract.Envelope
	if err := json.NewDecoder(gz).Decode(&env); err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	env.InstallID, env.BatchUUID = installID, batch
	for i := range env.Events {
		env.Events[i].InstallID = installID
	}
	if mutate != nil {
		mutate(&env)
	}
	raw, _ := json.Marshal(env)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	return buf.Bytes()
}

func (c *telemetryClient) ingest(body []byte) *http.Response {
	c.t.Helper()
	req := c.signedReq(http.MethodPost, "/v1/telemetry/ingest", body)
	req.Header.Set("Content-Encoding", "gzip")
	return c.do(req)
}

func TestTelemetryLaneEndToEnd(t *testing.T) {
	h := newTelemetryHarness(t)
	c := h.telemetryLogin(t)
	const batch = "0b5c3d1e-1111-4222-8333-444455557001"

	resp := c.ingest(goldenBody(t, c.installID, batch, nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ingest status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	var res store.TelemetryIngestResult
	decode(t, resp, &res)
	if res.Accepted != 5 || res.Duplicate {
		t.Fatalf("ingest = %+v; want 5 accepted", res)
	}
	// Same batch again: idempotent.
	resp = c.ingest(goldenBody(t, c.installID, batch, nil))
	decode(t, resp, &res)
	if !res.Duplicate {
		t.Fatalf("re-ingest = %+v; want duplicate", res)
	}

	resp = c.do(c.signedReq(http.MethodGet, "/v1/telemetry/me?full=1", nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("self view status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	var self store.TelemetrySelf
	decode(t, resp, &self)
	if self.InstallID != c.installID || self.Batches != 1 || len(self.Rows) != 5 {
		t.Fatalf("self view = %+v; want 1 batch, 5 rows", self)
	}

	resp = c.do(c.signedReq(http.MethodDelete, "/v1/telemetry/me", nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	var del struct {
		Deleted store.TelemetryDeletion `json:"deleted"`
	}
	decode(t, resp, &del)
	if del.Deleted.Events != 5 || del.Deleted.Install != 1 {
		t.Fatalf("delete = %+v", del.Deleted)
	}
	// The token died with the install.
	resp = c.do(c.signedReq(http.MethodGet, "/v1/telemetry/me", nil))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("after delete status=%d; want 401", resp.StatusCode)
	}
}

func TestTelemetryExchangeRefusesAccountDomainSignature(t *testing.T) {
	h := newTelemetryHarness(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	// A signature over the ACCOUNT exchange input must not mint a telemetry token.
	resp := h.telemetryExchangeRaw(t, pub, func(n string) []byte { return ed25519.Sign(priv, exchangeSigningInput(n, pub)) })
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s; want 401", resp.StatusCode, readAll(resp))
	}
	// And a signature by another key over the right input fails too.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	resp = h.telemetryExchangeRaw(t, pub, func(n string) []byte { return ed25519.Sign(other, telemetrySigningInput(n, pub)) })
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("foreign-key status=%d; want 401", resp.StatusCode)
	}
}

func TestTelemetryAndAccountCredentialsNeverCross(t *testing.T) {
	h := newTelemetryHarness(t)
	acct := h.login(t, "alice")
	tc := h.telemetryLogin(t)

	// Account token on the telemetry lane.
	ac := &telemetryClient{testClient: acct, installID: tc.installID}
	if resp := ac.do(ac.signedReq(http.MethodGet, "/v1/telemetry/me", nil)); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("account token on telemetry: status=%d; want 401", resp.StatusCode)
	}
	// Telemetry token on the account plane.
	if resp := tc.do(tc.signedReq(http.MethodGet, "/v1/devices", nil)); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("telemetry token on account plane: status=%d; want 401", resp.StatusCode)
	}
}

func TestTelemetryProofRequiredAndReplayRefused(t *testing.T) {
	h := newTelemetryHarness(t)
	c := h.telemetryLogin(t)

	req, _ := http.NewRequest(http.MethodGet, c.base+"/v1/telemetry/me", nil)
	req.Header.Set("Authorization", "Bearer "+c.token)
	if resp := c.do(req); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no proof: status=%d; want 401", resp.StatusCode)
	}

	proof := c.proof(http.MethodGet, "/v1/telemetry/me", nil, "fixedtelemetryjti22chars")
	for i, want := range []int{http.StatusOK, http.StatusUnauthorized} {
		req, _ := http.NewRequest(http.MethodGet, c.base+"/v1/telemetry/me", nil)
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("SBO-PoP", proof)
		if resp := c.do(req); resp.StatusCode != want {
			t.Fatalf("attempt %d: status=%d body=%s; want %d", i, resp.StatusCode, readAll(resp), want)
		}
	}
}

func telemetryErrCode(t *testing.T, resp *http.Response, want int) string {
	t.Helper()
	if resp.StatusCode != want {
		t.Fatalf("status=%d body=%s; want %d", resp.StatusCode, readAll(resp), want)
	}
	var e struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	decode(t, resp, &e)
	if e.Code != "" {
		return e.Code
	}
	return e.Error
}

func TestTelemetryIngestRefusals(t *testing.T) {
	// The deep rung needs a server that admits it (the default ceiling is
	// baseline: TestTelemetryTierCeiling).
	h := newTelemetryHarnessWith(t, func(o *api.Options) { o.TelemetryMaxTier = contract.TierDeep })
	c := h.telemetryLogin(t)
	other := h.telemetryLogin(t)
	ctx := context.Background()

	// Another install's id in the envelope.
	code := telemetryErrCode(t, c.ingest(goldenBody(t, other.installID, "0b5c3d1e-1111-4222-8333-444455557002", nil)), http.StatusForbidden)
	if code != "install_mismatch" {
		t.Fatalf("mismatch code=%q", code)
	}
	// A free-text field smuggled into an event.
	code = telemetryErrCode(t, c.ingest(goldenBody(t, c.installID, "0b5c3d1e-1111-4222-8333-444455557003", func(e *contract.Envelope) {
		e.Events[0].Fields["prompt"] = "please refactor my secret code"
	})), http.StatusBadRequest)
	if code != "bad_schema" {
		t.Fatalf("text field code=%q", code)
	}
	// A deep-only event at the baseline tier.
	deep := func(e *contract.Envelope) {
		e.Events = append(e.Events, contract.Event{
			Event: contract.EventDiagCommand, EventVersion: 1, SchemaVersion: e.Events[0].SchemaVersion,
			TS: e.Events[0].TS, InstallID: e.InstallID, Seq: 200,
			Classification: contract.ClassPseudonymized, Purpose: contract.PurposeFeature,
			Fields: map[string]any{"tool_name": "shell", "argv_trunc": "go test ./...", "exit": 0},
		})
		e.EventCount, e.SeqEnd = len(e.Events), 200
	}
	code = telemetryErrCode(t, c.ingest(goldenBody(t, c.installID, "0b5c3d1e-1111-4222-8333-444455557004", deep)), http.StatusForbidden)
	if code != "consent_missing" {
		t.Fatalf("deep at baseline code=%q", code)
	}
	// Consent to deep (with the disclosure digest), then the same batch lands.
	cb, _ := json.Marshal(map[string]string{"tier": "deep", "deep_digest": contract.DeepDisclosureDigest()})
	if resp := c.do(c.signedReq(http.MethodPost, "/v1/telemetry/consent", cb)); resp.StatusCode != http.StatusOK {
		t.Fatalf("consent deep status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	// The principal's tier is read per token introspection, so the next call sees deep.
	if resp := c.ingest(goldenBody(t, c.installID, "0b5c3d1e-1111-4222-8333-444455557004", deep)); resp.StatusCode != http.StatusOK {
		t.Fatalf("deep after consent status=%d body=%s", resp.StatusCode, readAll(resp))
	}

	// Refusals were quarantined content-free (reason + size only).
	v, err := h.store.TelemetrySelfView(ctx, c.installID, false, 0)
	if err != nil || v.Quarantine != 3 {
		t.Fatalf("quarantine rows = %d, %v; want 3", v.Quarantine, err)
	}
}

// newTelemetryHarness is newHarness with the telemetry lane on (it is off
// by default: Options.TelemetryLane, SBCI_TELEMETRY_LANE) and the telemetry
// rail released: the cloud fork-track step F001 seeds the rail's kill switch
// ACTIVE (lead ruling B7), so a test that ingests releases it first, as the
// operator does at the production roll.
func newTelemetryHarness(t *testing.T) *harness {
	t.Helper()
	return newTelemetryHarnessWith(t, nil)
}

// newTelemetryHarnessWith is newTelemetryHarness with further option edits.
func newTelemetryHarnessWith(t *testing.T, opts func(*api.Options)) *harness {
	t.Helper()
	return newTelemetryHarnessLane(t, true, opts)
}

// newTelemetryHarnessLane is newTelemetryHarnessWith with the lane switch
// set to lane: the seven device routes serve either way (with the lane off
// exactly as before the lane merged), so the tests that pin them run both.
func newTelemetryHarnessLane(t *testing.T, lane bool, opts func(*api.Options)) *harness {
	t.Helper()
	h := newHarnessWith(t, harnessSetup{opts: func(o *api.Options) {
		o.TelemetryLane = lane
		if opts != nil {
			opts(o)
		}
	}})
	if err := h.store.SetKillSwitch(context.Background(), "global", "telemetry", false); err != nil {
		t.Fatalf("release the telemetry kill switch: %v", err)
	}
	return h
}

// laneModes runs fn once with the lane off and once with it on.
func laneModes(t *testing.T, fn func(t *testing.T, lane bool)) {
	for _, lane := range []bool{false, true} {
		t.Run(map[bool]string{false: "lane_off", true: "lane_on"}[lane], func(t *testing.T) { fn(t, lane) })
	}
}

// TestTelemetryPausedOnAFreshStore pins the B7 seed: a store that has only
// run its migrations takes no telemetry, creates no install (v1.49.2 N4), and
// the config route says so, until the operator releases the switch.
func TestTelemetryPausedOnAFreshStore(t *testing.T) {
	laneModes(t, testTelemetryPausedOnAFreshStore)
}

func testTelemetryPausedOnAFreshStore(t *testing.T, lane bool) {
	h := newHarnessWith(t, harnessSetup{opts: func(o *api.Options) { o.TelemetryLane = lane }})
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(n string) []byte { return ed25519.Sign(priv, telemetrySigningInput(n, pub)) }
	code := telemetryErrCode(t, h.telemetryExchangeRaw(t, pub, sign), http.StatusServiceUnavailable)
	if code != "telemetry_paused" {
		t.Fatalf("fresh store exchange code=%q, want telemetry_paused", code)
	}
	resp, err := h.srv.Client().Get(h.srv.URL + "/v1/telemetry/config")
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	var cfg struct {
		MaxTier string `json:"max_tier"`
		Paused  bool   `json:"paused"`
	}
	decode(t, resp, &cfg)
	if cfg.MaxTier != contract.TierOff || !cfg.Paused {
		t.Fatalf("config on a fresh store = %+v, want max_tier off and paused", cfg)
	}
}

func TestTelemetryKillSwitch(t *testing.T) {
	laneModes(t, testTelemetryKillSwitch)
}

func testTelemetryKillSwitch(t *testing.T, lane bool) {
	h := newTelemetryHarnessLane(t, lane, nil)
	c := h.telemetryLogin(t)
	ctx := context.Background()
	if err := h.store.SetKillSwitch(ctx, "global", "telemetry", true); err != nil {
		t.Fatalf("SetKillSwitch: %v", err)
	}
	code := telemetryErrCode(t, c.ingest(goldenBody(t, c.installID, "0b5c3d1e-1111-4222-8333-444455557005", nil)), http.StatusServiceUnavailable)
	if code != "telemetry_paused" {
		t.Fatalf("paused code=%q", code)
	}
	resp, err := h.srv.Client().Get(h.srv.URL + "/v1/telemetry/config")
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	var cfg struct {
		MaxTier string `json:"max_tier"`
		Paused  bool   `json:"paused"`
	}
	decode(t, resp, &cfg)
	if cfg.MaxTier != contract.TierOff || !cfg.Paused {
		t.Fatalf("config while paused = %+v", cfg)
	}
}

func TestTelemetryRevokeBlocksTheKey(t *testing.T) {
	h := newTelemetryHarness(t)
	c := h.telemetryLogin(t)
	if resp := c.do(c.signedReq(http.MethodPost, "/v1/telemetry/revoke", nil)); resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	resp := h.telemetryExchangeRaw(t, c.pub, func(n string) []byte { return ed25519.Sign(c.priv, telemetrySigningInput(n, c.pub)) })
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("exchange after revoke status=%d; want 403", resp.StatusCode)
	}
}

// TestTelemetryExchangeNoCreate pins v1.49.2 N1: an exchange that asks not to
// create answers 404 not_registered for a key the server has never seen, and
// leaves nothing behind, so reading or deleting your own data never registers
// you. A key the server already holds still exchanges.
func TestTelemetryExchangeNoCreate(t *testing.T) {
	laneModes(t, testTelemetryExchangeNoCreate)
}

func testTelemetryExchangeNoCreate(t *testing.T, lane bool) {
	h := newTelemetryHarnessLane(t, lane, nil)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(n string) []byte { return ed25519.Sign(priv, telemetrySigningInput(n, pub)) }
	for i := 0; i < 2; i++ { // the second asks again: the first left no row
		if code := telemetryErrCode(t, h.telemetryExchangeWith(t, pub, sign, true), http.StatusNotFound); code != "not_registered" {
			t.Fatalf("no_create exchange %d code=%q, want not_registered", i, code)
		}
	}
	// A normal exchange registers the key; no_create then exchanges it.
	if resp := h.telemetryExchangeRaw(t, pub, sign); resp.StatusCode != http.StatusOK {
		t.Fatalf("create exchange status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	resp := h.telemetryExchangeWith(t, pub, sign, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("no_create exchange of a held key status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	_ = resp.Body.Close()
}

// TestTelemetryPausedCreatesNoInstall pins v1.49.2 N4: while the kill switch
// is engaged a new device key gets 503 telemetry_paused and no install row,
// while a key the server already holds still exchanges (so its owner can read,
// delete or revoke what is held).
func TestTelemetryPausedCreatesNoInstall(t *testing.T) {
	laneModes(t, testTelemetryPausedCreatesNoInstall)
}

func testTelemetryPausedCreatesNoInstall(t *testing.T, lane bool) {
	h := newTelemetryHarnessLane(t, lane, nil)
	held := h.telemetryLogin(t)
	ctx := context.Background()
	if err := h.store.SetKillSwitch(ctx, "global", "telemetry", true); err != nil {
		t.Fatalf("SetKillSwitch: %v", err)
	}
	// No batch is accepted while paused, the lane on or off.
	if code := telemetryErrCode(t, held.ingest(goldenBody(t, held.installID, "0b5c3d1e-1111-4222-8333-444455557006", nil)), http.StatusServiceUnavailable); code != "telemetry_paused" {
		t.Fatalf("paused ingest code=%q, want telemetry_paused", code)
	}
	if v, err := h.store.TelemetrySelfView(ctx, held.installID, false, 0); err != nil || v.Batches != 0 {
		t.Fatalf("after a paused ingest the install holds %d batches (%v), want 0", v.Batches, err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(n string) []byte { return ed25519.Sign(priv, telemetrySigningInput(n, pub)) }
	if code := telemetryErrCode(t, h.telemetryExchangeRaw(t, pub, sign), http.StatusServiceUnavailable); code != "telemetry_paused" {
		t.Fatalf("paused exchange of a new key code=%q, want telemetry_paused", code)
	}
	// Nothing was created: asking without create still finds no install.
	if code := telemetryErrCode(t, h.telemetryExchangeWith(t, pub, sign, true), http.StatusNotFound); code != "not_registered" {
		t.Fatalf("after a paused exchange, no_create code=%q, want not_registered", code)
	}
	heldSign := func(n string) []byte { return ed25519.Sign(held.priv, telemetrySigningInput(n, held.pub)) }
	resp := h.telemetryExchangeRaw(t, held.pub, heldSign)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("paused exchange of a held key status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	_ = resp.Body.Close()
}
