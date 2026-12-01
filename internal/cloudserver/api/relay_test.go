package api_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/api"
)

// relay_test.go covers the sealed cloud-session relay (relay.go, cloud
// migration 0163, lane CCP-C) over PostgreSQL with the server bound to the
// sbci_api role: dark by default; register (token once), put, status, pull,
// open on the "node", ack deletes; every put refusal stores nothing; the
// relay never holds plaintext; rotation and opt-out kill the old token and
// delete waiting frames; per-token rate limit; retention sweep; and tenant
// isolation between two accounts.

func newRelayHarness(t *testing.T, mut func(*api.Options)) *harness {
	t.Helper()
	return newHarnessWith(t, harnessSetup{opts: func(o *api.Options) {
		o.RelayEnabled = true
		if mut != nil {
			mut(o)
		}
	}})
}

type relayRegistration struct {
	Token string `json:"token"`
	Inbox struct {
		Active bool   `json:"active"`
		KeyID  string `json:"key_id"`
	} `json:"inbox"`
	DroppedFrames int64 `json:"dropped_frames"`
}

func registerRelay(t *testing.T, c *testClient, k cloudrelay.KeyPair) relayRegistration {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"public_key": k.PublicKey(), "consent_version": cloudrelay.ConsentVersion})
	resp := c.do(c.signedReq("PUT", "/v1/relay/inbox", body))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("the token answer is cacheable")
	}
	var reg relayRegistration
	decode(t, resp, &reg)
	if _, err := cloudrelay.ParseToken(reg.Token); err != nil || reg.Inbox.KeyID != k.KeyID() || !reg.Inbox.Active {
		t.Fatalf("registration %+v (%v)", reg, err)
	}
	return reg
}

func putFrame(t *testing.T, h *harness, token string, body []byte, keyHeader string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", h.srv.URL+cloudrelay.PutPath, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if keyHeader != "" {
		req.Header.Set(cloudrelay.HeaderKeyID, keyHeader)
	}
	req.Header.Set("Content-Type", cloudrelay.FrameContentType)
	resp, err := h.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw := readAll(resp)
	var e struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal([]byte(raw), &e)
	return resp.StatusCode, e.Code
}

type pulledFrame struct {
	FrameID    string `json:"frame_id"`
	KeyID      string `json:"key_id"`
	Ciphertext string `json:"ciphertext"`
}

var relayTestMAC = func() cloudrelay.SenderMAC {
	m, err := cloudrelay.GenerateSenderMAC(nil)
	if err != nil {
		panic(err)
	}
	return m
}()

// relayCall posts a pull or ack body and returns the status and the error
// code (if any).
func relayCall(t *testing.T, c *testClient, path string, body any) (int, string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	resp := c.do(c.signedReq("POST", path, raw))
	out := readAll(resp)
	var e struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal([]byte(out), &e)
	return resp.StatusCode, e.Code
}

func pullRelay(t *testing.T, c *testClient, keyID string) []pulledFrame {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"max": 20, "key_id": keyID})
	resp := c.do(c.signedReq("POST", "/v1/relay/pull", body))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pull status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	var out struct {
		Frames []pulledFrame `json:"frames"`
	}
	decode(t, resp, &out)
	return out.Frames
}

func ackRelay(t *testing.T, c *testClient, keyID string, ids ...string) int64 {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"frame_ids": ids, "key_id": keyID})
	resp := c.do(c.signedReq("POST", "/v1/relay/ack", body))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ack status=%d body=%s", resp.StatusCode, readAll(resp))
	}
	var out struct {
		Deleted int64 `json:"deleted"`
	}
	decode(t, resp, &out)
	return out.Deleted
}

// storedCiphertexts reads every frame the relay holds for the account, as the
// shared fixture role in the account's tenant.
func storedCiphertexts(t *testing.T, h *harness, accountID string) [][]byte {
	t.Helper()
	var out [][]byte
	err := h.store.WithAccount(context.Background(), accountID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT ciphertext FROM relay_frames ORDER BY created_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b []byte
			if err := rows.Scan(&b); err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

const relayPlaintext = `{"sessions":[{"id":"cc-cloud-1","project_root":"/home/user/very-private-repo","git_branch":"feat/secret-codename"}]}`

func TestRelayDarkByDefault(t *testing.T) {
	h := newHarness(t)
	c := h.login(t, "relay-dark")
	for _, path := range []string{"/v1/relay/inbox", "/v1/relay/pull"} {
		resp := c.do(c.signedReq("POST", path, []byte(`{}`)))
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s answered %d with the relay off", path, resp.StatusCode)
		}
		readAll(resp)
	}
	if st, _ := putFrame(t, h, "sborl_x", []byte("x"), ""); st != http.StatusNotFound {
		t.Fatalf("put answered %d with the relay off", st)
	}
}

func TestRelayRoundTripNeverStoresPlaintext(t *testing.T) {
	h := newRelayHarness(t, nil)
	c := h.login(t, "relay-alice")
	k, _ := cloudrelay.GenerateKey(nil)
	reg := registerRelay(t, c, k)

	frame, err := cloudrelay.Seal(nil, k.PublicKey(), relayTestMAC, []byte(relayPlaintext))
	if err != nil {
		t.Fatal(err)
	}
	if st, code := putFrame(t, h, reg.Token, frame, k.KeyID()); st != http.StatusAccepted {
		t.Fatalf("put = %d %s", st, code)
	}

	// The relay holds exactly the sealed bytes, and nothing readable.
	stored := storedCiphertexts(t, h, c.accountID)
	if len(stored) != 1 || !bytes.Equal(stored[0], frame) {
		t.Fatalf("stored %d frames", len(stored))
	}
	for _, needle := range []string{"very-private-repo", "secret-codename", "sessions", "cc-cloud-1"} {
		if bytes.Contains(stored[0], []byte(needle)) {
			t.Fatalf("the relay holds plaintext %q", needle)
		}
	}

	// Status shows one waiting frame; the token is never echoed.
	resp := c.do(c.signedReq("GET", "/v1/relay/inbox", nil))
	raw := readAll(resp)
	if !strings.Contains(raw, `"pending_frames":1`) || strings.Contains(raw, reg.Token) || strings.Contains(raw, cloudrelay.HashToken(reg.Token)) {
		t.Fatalf("status = %s", raw)
	}

	// The node pulls, opens, acks.
	frames := pullRelay(t, c, k.KeyID())
	if len(frames) != 1 || frames[0].KeyID != k.KeyID() {
		t.Fatalf("pulled %+v", frames)
	}
	ct, _ := base64.StdEncoding.DecodeString(frames[0].Ciphertext)
	pt, err := cloudrelay.Open(k, relayTestMAC, ct)
	if err != nil || string(pt.Batch) != relayPlaintext {
		t.Fatalf("open: %v %q", err, pt.Batch)
	}
	// Leased: a second pull inside the lease returns nothing.
	if again := pullRelay(t, c, k.KeyID()); len(again) != 0 {
		t.Fatalf("leased frame pulled twice: %+v", again)
	}
	if n := ackRelay(t, c, k.KeyID(), frames[0].FrameID); n != 1 {
		t.Fatalf("ack deleted %d", n)
	}
	if left := storedCiphertexts(t, h, c.accountID); len(left) != 0 {
		t.Fatalf("delete on ack left %d frames", len(left))
	}
}

func TestRelayPutRefusalsStoreNothing(t *testing.T) {
	h := newRelayHarness(t, nil)
	c := h.login(t, "relay-bob")
	k, _ := cloudrelay.GenerateKey(nil)
	other, _ := cloudrelay.GenerateKey(nil)
	reg := registerRelay(t, c, k)
	sealed, _ := cloudrelay.Seal(nil, k.PublicKey(), relayTestMAC, []byte(relayPlaintext))
	forOther, _ := cloudrelay.Seal(nil, other.PublicKey(), relayTestMAC, []byte(relayPlaintext))
	big := make([]byte, cloudrelay.MaxFrameBytes+1)
	copy(big, sealed)

	cases := []struct {
		name   string
		token  string
		body   []byte
		header string
		status int
		code   string
	}{
		{"no token", "", sealed, "", 401, "relay_token_missing"},
		{"not a relay token", "sbocs_abc", sealed, "", 401, "relay_token_invalid"},
		{"unknown token", "sborl_" + strings.Repeat("A", 43), sealed, "", 401, "relay_token_invalid"},
		{"plaintext JSON", reg.Token, []byte(relayPlaintext), "", 400, "relay_not_sealed"},
		{"gzip plaintext", reg.Token, []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3}, "", 400, "relay_not_sealed"},
		{"header disagrees", reg.Token, sealed, other.KeyID(), 400, "relay_not_sealed"},
		{"sealed to another key", reg.Token, forOther, "", 409, "relay_key_mismatch"},
		{"too large", reg.Token, big, "", 413, "payload_too_large"},
	}
	for _, tc := range cases {
		st, code := putFrame(t, h, tc.token, tc.body, tc.header)
		if st != tc.status || code != tc.code {
			t.Errorf("%s: %d %q, want %d %q", tc.name, st, code, tc.status, tc.code)
		}
	}
	if left := storedCiphertexts(t, h, c.accountID); len(left) != 0 {
		t.Fatalf("refused puts stored %d frames", len(left))
	}
}

func TestRelayRotationAndOptOut(t *testing.T) {
	h := newRelayHarness(t, nil)
	c := h.login(t, "relay-carol")
	k1, _ := cloudrelay.GenerateKey(nil)
	reg1 := registerRelay(t, c, k1)
	f1, _ := cloudrelay.Seal(nil, k1.PublicKey(), relayTestMAC, []byte("one"))
	if st, _ := putFrame(t, h, reg1.Token, f1, ""); st != http.StatusAccepted {
		t.Fatalf("put %d", st)
	}

	// Rotation: a new key and token; the old token is dead and the frame
	// sealed to the old key is gone.
	k2, _ := cloudrelay.GenerateKey(nil)
	reg2 := registerRelay(t, c, k2)
	if reg2.DroppedFrames != 1 {
		t.Fatalf("rotation dropped %d frames", reg2.DroppedFrames)
	}
	if st, code := putFrame(t, h, reg1.Token, f1, ""); st != 401 || code != "relay_token_revoked" {
		t.Fatalf("old token: %d %s", st, code)
	}
	f2, _ := cloudrelay.Seal(nil, k2.PublicKey(), relayTestMAC, []byte("two"))
	if st, _ := putFrame(t, h, reg2.Token, f2, ""); st != http.StatusAccepted {
		t.Fatalf("new token put %d", st)
	}

	// Opt-out: token dead, every waiting frame deleted.
	resp := c.do(c.signedReq("DELETE", "/v1/relay/inbox", nil))
	raw := readAll(resp)
	if resp.StatusCode != 200 || !strings.Contains(raw, `"deleted_frames":1`) {
		t.Fatalf("revoke %d %s", resp.StatusCode, raw)
	}
	if st, code := putFrame(t, h, reg2.Token, f2, ""); st != 401 || code != "relay_token_revoked" {
		t.Fatalf("after opt-out: %d %s", st, code)
	}
	if left := storedCiphertexts(t, h, c.accountID); len(left) != 0 {
		t.Fatalf("opt-out left %d frames", len(left))
	}
	// A consent text the server does not know is refused.
	body, _ := json.Marshal(map[string]string{"public_key": k2.PublicKey(), "consent_version": "ccp-relay-consent-v0"})
	resp = c.do(c.signedReq("PUT", "/v1/relay/inbox", body))
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("old consent text: %d", resp.StatusCode)
	}
	readAll(resp)
}

func TestRelayPutRateLimit(t *testing.T) {
	h := newRelayHarness(t, func(o *api.Options) { o.RelayPutsPerMinute = 2 })
	c := h.login(t, "relay-dave")
	k, _ := cloudrelay.GenerateKey(nil)
	reg := registerRelay(t, c, k)
	f, _ := cloudrelay.Seal(nil, k.PublicKey(), relayTestMAC, []byte("x"))
	for i := 0; i < 2; i++ {
		if st, _ := putFrame(t, h, reg.Token, f, ""); st != http.StatusAccepted {
			t.Fatalf("put %d: %d", i, st)
		}
	}
	if st, _ := putFrame(t, h, reg.Token, f, ""); st != http.StatusTooManyRequests {
		t.Fatalf("third put %d, want 429", st)
	}
}

func TestRelayRetentionAndIsolation(t *testing.T) {
	h := newRelayHarness(t, nil)
	a := h.login(t, "relay-erin")
	b := h.login(t, "relay-frank")
	ka, _ := cloudrelay.GenerateKey(nil)
	kb, _ := cloudrelay.GenerateKey(nil)
	ra := registerRelay(t, a, ka)
	registerRelay(t, b, kb)
	fa, _ := cloudrelay.Seal(nil, ka.PublicKey(), relayTestMAC, []byte("for erin"))
	if st, _ := putFrame(t, h, ra.Token, fa, ""); st != http.StatusAccepted {
		t.Fatalf("put %d", st)
	}
	// B sees nothing of A's, and cannot ack A's frame.
	if got := pullRelay(t, b, kb.KeyID()); len(got) != 0 {
		t.Fatalf("b pulled %+v", got)
	}
	ids := func() []string {
		var out []string
		_ = h.store.WithAccount(context.Background(), a.accountID, func(ctx context.Context, tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT frame_id::text FROM relay_frames`)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var s string
				_ = rows.Scan(&s)
				out = append(out, s)
			}
			return nil
		})
		return out
	}()
	if len(ids) != 1 {
		t.Fatalf("a holds %d frames", len(ids))
	}
	if n := ackRelay(t, b, kb.KeyID(), ids[0]); n != 0 {
		t.Fatalf("b acked a's frame (%d)", n)
	}
	// Retention: the sweep deletes a frame past its expiry, unread.
	n, err := h.store.SweepExpiredRelayFrames(context.Background(), time.Now().Add(cloudrelay.Retention+time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("sweep = %d, %v", n, err)
	}
	if left := storedCiphertexts(t, h, a.accountID); len(left) != 0 {
		t.Fatalf("sweep left %d", len(left))
	}
}

// TestRelayPullAckBoundToTheNodesKey (lane CCP-INT finding D1): two computers
// on one account. After the second registers, the first one's pull and ack
// answer 409 relay_registered_elsewhere and delete nothing; the second
// computer is served its own frames; a pull or ack naming no key is refused.
func TestRelayPullAckBoundToTheNodesKey(t *testing.T) {
	h := newRelayHarness(t, nil)
	c := h.login(t, "relay-twokeys")
	k1, _ := cloudrelay.GenerateKey(nil)
	k2, _ := cloudrelay.GenerateKey(nil)
	registerRelay(t, c, k1)
	reg2 := registerRelay(t, c, k2) // the second computer
	f, _ := cloudrelay.Seal(nil, k2.PublicKey(), relayTestMAC, []byte("for node 2"))
	if st, _ := putFrame(t, h, reg2.Token, f, ""); st != http.StatusAccepted {
		t.Fatalf("put %d", st)
	}
	if st, code := relayCall(t, c, "/v1/relay/pull", map[string]any{"max": 20, "key_id": k1.KeyID()}); st != http.StatusConflict || code != cloudrelay.CodeRegisteredElsewhere {
		t.Fatalf("node 1 pull: %d %s", st, code)
	}
	frames := pullRelay(t, c, k2.KeyID())
	if len(frames) != 1 {
		t.Fatalf("node 2 pulled %d", len(frames))
	}
	if st, code := relayCall(t, c, "/v1/relay/ack", map[string]any{"frame_ids": []string{frames[0].FrameID}, "key_id": k1.KeyID()}); st != http.StatusConflict || code != cloudrelay.CodeRegisteredElsewhere {
		t.Fatalf("node 1 ack: %d %s", st, code)
	}
	if left := storedCiphertexts(t, h, c.accountID); len(left) != 1 {
		t.Fatalf("node 1 ack deleted node 2's frame (%d left)", len(left))
	}
	for _, path := range []string{"/v1/relay/pull", "/v1/relay/ack"} {
		if st, _ := relayCall(t, c, path, map[string]any{"max": 20, "frame_ids": []string{frames[0].FrameID}}); st != http.StatusBadRequest {
			t.Fatalf("%s with no key_id: %d", path, st)
		}
	}
	if n := ackRelay(t, c, k2.KeyID(), frames[0].FrameID); n != 1 {
		t.Fatalf("node 2 ack deleted %d", n)
	}
}
