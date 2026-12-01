package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// relay.go is the HTTP surface of the sealed cloud-session relay (lane CCP-C,
// cloud migration 0163; docs/cloud-sessions.md "Individual delivery through
// the sealed relay"; ledger CCPLUG-3). Dark unless Options.RelayEnabled
// (SBCI_RELAY=1): every route answers 404 while it is off.
//
// Two kinds of caller:
//
//   - The owner's NODE, with its device credential (Bearer + PoP, the
//     authenticate middleware, the /v1 API host): register the inbox and get
//     the put token once (PUT /v1/relay/inbox), read its status (GET), turn
//     it off (DELETE), pull frames (POST /v1/relay/pull) and ack them (POST
//     /v1/relay/ack; the ack deletes).
//   - The plugin's flush in a Claude Code cloud VM, with only the put token
//     (POST /relay/v1/frames, on the relay host): append one sealed frame.
//     The body must be a sealed frame (cloudrelay.FrameKeyID) for the inbox's
//     key; a body that is not is refused before anything is stored, so the
//     relay never stores an unsealed batch.
//
// The relay cannot read a frame: it has no key, and the store has no
// plaintext column.

// relayPutBucket is the shared rate-limit bucket for puts, keyed by inbox.
const relayPutBucket = "relay_put"

// relayPutPattern is the mux pattern of the put route: "POST " plus
// cloudrelay.PutPath, spelled as a literal so retired_test.go's source scan
// can read it (relay_test.go pins it to cloudrelay.PutPath). It lives on the
// relay host, outside the /v1 and /portal/api families.
const relayPutPattern = "POST /relay/v1/frames"

// relayRegisterRequest is the body of PUT /v1/relay/inbox.
type relayRegisterRequest struct {
	PublicKey      string `json:"public_key"`
	ConsentVersion string `json:"consent_version"`
}

// relayInboxView is an inbox on the wire (never the token or its hash).
type relayInboxView struct {
	Active          bool   `json:"active"`
	KeyID           string `json:"key_id,omitempty"`
	ConsentVersion  string `json:"consent_version,omitempty"`
	CreatedAt       string `json:"created_at,omitempty"`
	TokenExpiresAt  string `json:"token_expires_at,omitempty"`
	LastPutAt       string `json:"last_put_at,omitempty"`
	PutCount        int64  `json:"put_count"`
	PendingFrames   int64  `json:"pending_frames"`
	PendingBytes    int64  `json:"pending_bytes"`
	OldestPendingAt string `json:"oldest_pending_at,omitempty"`
	RetentionSecs   int64  `json:"retention_seconds"`
}

func relayView(in store.RelayInbox) relayInboxView {
	v := relayInboxView{
		Active: true, KeyID: in.KeyID, ConsentVersion: in.ConsentVersion,
		CreatedAt: in.CreatedAt.UTC().Format(time.RFC3339), TokenExpiresAt: in.TokenExpiresAt.UTC().Format(time.RFC3339),
		PutCount: in.PutCount, PendingFrames: in.PendingFrames, PendingBytes: in.PendingBytes,
		RetentionSecs: int64(cloudrelay.Retention / time.Second),
	}
	if in.LastPutAt != nil {
		v.LastPutAt = in.LastPutAt.UTC().Format(time.RFC3339)
	}
	if in.OldestPendingAt != nil {
		v.OldestPendingAt = in.OldestPendingAt.UTC().Format(time.RFC3339)
	}
	return v
}

// mountRelay registers the relay routes. Off, it registers nothing, so every
// relay path falls through to the mux's 404.
func (s *Server) mountRelay(mux *http.ServeMux) {
	if !s.relayEnabled {
		return
	}
	mux.Handle("PUT /v1/relay/inbox", s.authenticate(http.HandlerFunc(s.handleRelayRegister)))
	mux.Handle("GET /v1/relay/inbox", s.authenticate(http.HandlerFunc(s.handleRelayStatus)))
	mux.Handle("DELETE /v1/relay/inbox", s.authenticate(http.HandlerFunc(s.handleRelayRevoke)))
	mux.Handle("POST /v1/relay/pull", s.authenticate(http.HandlerFunc(s.handleRelayPull)))
	mux.Handle("POST /v1/relay/ack", s.authenticate(http.HandlerFunc(s.handleRelayAck)))
	mux.Handle(relayPutPattern, s.rateLimitIP(http.HandlerFunc(s.handleRelayPut)))
}

// handleRelayRegister is PUT /v1/relay/inbox: the node registers its relay
// public key under the consent text it showed, and receives the put token
// ONCE. A second registration replaces the first (rotation): the earlier
// token stops working and frames sealed to the earlier key are deleted.
func (s *Server) handleRelayRegister(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	var req relayRegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	raw, keyID, err := cloudrelay.ParsePublicKey(req.PublicKey)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "relay_bad_key", "public_key is not a relay public key")
		return
	}
	// The consent the node showed must be the text this server knows: a node
	// on an older text re-shows the new one before it can register.
	if req.ConsentVersion != cloudrelay.ConsentVersion {
		writeErr(w, http.StatusConflict, "relay_consent_outdated", "the consent text changed; show the current text and register again")
		return
	}
	token, err := cloudrelay.NewToken(nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not mint a relay token")
		return
	}
	now := s.now()
	in, dropped, err := s.store.RegisterRelayInbox(r.Context(), store.RelayInboxRegistration{
		AccountID: p.AccountID, DeviceID: p.DeviceID, KeyID: keyID, PublicKey: raw,
		TokenHash: cloudrelay.HashToken(token), ConsentVersion: req.ConsentVersion,
		TokenExpiresAt: now.Add(cloudrelay.TokenLifetime),
	}, now)
	if err != nil {
		s.log.Error("cloudserver/api: relay register", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not register the relay inbox")
		return
	}
	s.audit(r.Context(), p.AccountID, "relay_inbox_registered")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{
		"inbox":          relayView(in),
		"token":          token,
		"dropped_frames": dropped,
		"put_path":       cloudrelay.PutPath,
		"note":           "Shown once. Store it as a network secret on the relay host of your Claude Code cloud environment (Authorization: Bearer <token>).",
	})
}

// handleRelayStatus is GET /v1/relay/inbox.
func (s *Server) handleRelayStatus(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	in, err := s.store.RelayInboxStatus(r.Context(), p.AccountID)
	if errors.Is(err, store.ErrRelayNoInbox) {
		writeJSON(w, http.StatusOK, relayInboxView{RetentionSecs: int64(cloudrelay.Retention / time.Second)})
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not read the relay inbox")
		return
	}
	writeJSON(w, http.StatusOK, relayView(in))
}

// handleRelayRevoke is DELETE /v1/relay/inbox: opt-out. The token stops
// working and every waiting frame is deleted.
func (s *Server) handleRelayRevoke(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	revoked, dropped, err := s.store.RevokeRelayInbox(r.Context(), p.AccountID, s.now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not revoke the relay inbox")
		return
	}
	s.audit(r.Context(), p.AccountID, "relay_inbox_revoked")
	writeJSON(w, http.StatusOK, map[string]any{"revoked": revoked, "deleted_frames": dropped})
}

// relayPullRequest is the body of POST /v1/relay/pull. KeyID is the node's
// own relay key id: the relay serves only that key's frames, and only while
// it is the account's active inbox key (lane CCP-INT finding D1).
type relayPullRequest struct {
	Max   int    `json:"max"`
	KeyID string `json:"key_id"`
}

// writeRelayKeyRefusal answers a pull or ack whose key is not the account's
// active inbox key: the node stops and reports it (never pulls or deletes
// another computer's frames).
func writeRelayKeyRefusal(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, store.ErrRelayKeyElsewhere):
		writeErr(w, http.StatusConflict, cloudrelay.CodeRegisteredElsewhere, "the relay inbox is registered to another key (another computer, or a newer key)")
		return true
	case errors.Is(err, store.ErrRelayNoInbox):
		writeErr(w, http.StatusConflict, cloudrelay.CodeRegisteredElsewhere, "there is no active relay inbox for this key")
		return true
	}
	return false
}

// relayFrameView is one pulled frame on the wire.
type relayFrameView struct {
	FrameID    string `json:"frame_id"`
	KeyID      string `json:"key_id"`
	Ciphertext string `json:"ciphertext"` // base64 (std)
	CreatedAt  string `json:"created_at"`
	ExpiresAt  string `json:"expires_at"`
}

// handleRelayPull is POST /v1/relay/pull: lease up to max waiting frames.
func (s *Server) handleRelayPull(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	var req relayPullRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Max <= 0 || req.Max > cloudrelay.MaxPullFrames {
		req.Max = cloudrelay.MaxPullFrames
	}
	if !cloudrelay.ValidKeyID(req.KeyID) {
		writeErr(w, http.StatusBadRequest, "bad_request", "key_id must name the node's relay key")
		return
	}
	frames, err := s.store.PullRelayFrames(r.Context(), p.AccountID, req.KeyID, req.Max, cloudrelay.MaxPullBytes, cloudrelay.LeaseDuration, s.now())
	if writeRelayKeyRefusal(w, err) {
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not pull relay frames")
		return
	}
	out := make([]relayFrameView, 0, len(frames))
	for _, f := range frames {
		out = append(out, relayFrameView{
			FrameID: f.FrameID, KeyID: f.KeyID, Ciphertext: base64.StdEncoding.EncodeToString(f.Ciphertext),
			CreatedAt: f.CreatedAt.UTC().Format(time.RFC3339), ExpiresAt: f.ExpiresAt.UTC().Format(time.RFC3339),
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"frames": out, "lease_seconds": int64(cloudrelay.LeaseDuration / time.Second)})
}

// relayAckRequest is the body of POST /v1/relay/ack. KeyID is the node's own
// relay key id: only that key's frames are deleted (finding D1).
type relayAckRequest struct {
	FrameIDs []string `json:"frame_ids"`
	KeyID    string   `json:"key_id"`
}

// handleRelayAck is POST /v1/relay/ack: delete the named frames.
func (s *Server) handleRelayAck(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	var req relayAckRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.FrameIDs) == 0 || len(req.FrameIDs) > cloudrelay.MaxAckIDs {
		writeErr(w, http.StatusBadRequest, "bad_request", "frame_ids must name 1 to 100 frames")
		return
	}
	for _, id := range req.FrameIDs {
		if _, err := uuid.Parse(id); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "frame_ids holds a value that is not a frame id")
			return
		}
	}
	if !cloudrelay.ValidKeyID(req.KeyID) {
		writeErr(w, http.StatusBadRequest, "bad_request", "key_id must name the node's relay key")
		return
	}
	n, err := s.store.AckRelayFrames(r.Context(), p.AccountID, req.KeyID, req.FrameIDs)
	if writeRelayKeyRefusal(w, err) {
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not ack relay frames")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": n})
}

// relayPutLimiter is the shared counter the put rate runs on, or the
// fail-closed sentinel when the server has none (finding D8: never unmetered).
func (s *Server) relayPutLimiter() RateLimiter {
	if s.rl == nil || s.rl.ip == nil || s.rl.ip.backend == nil {
		return unavailableRateLimiter{}
	}
	return s.rl.ip.backend
}

// writeRelayErr writes a put refusal: the flush reads the code.
func writeRelayErr(w http.ResponseWriter, status int, code, msg string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="relay"`)
	}
	writeErr(w, status, code, msg)
}

// handleRelayPut is POST /relay/v1/frames: the plugin's flush appends one
// sealed frame with the put token. Order: token (401), rate (429), size
// (413), sealed shape and key (400 / 409), caps (429), store.
func (s *Server) handleRelayPut(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	if strings.TrimSpace(r.Header.Get("Authorization")) == "" {
		writeRelayErr(w, http.StatusUnauthorized, "relay_token_missing", "a relay token is required")
		return
	}
	tok, err := cloudrelay.TokenFromAuthorization(r.Header.Get("Authorization"))
	if err != nil {
		writeRelayErr(w, http.StatusUnauthorized, "relay_token_invalid", "not a relay token")
		return
	}
	in, err := s.store.ResolveRelayToken(ctx, cloudrelay.HashToken(tok))
	if errors.Is(err, store.ErrRelayTokenUnknown) {
		// Rate-bounded per client (auditRowLimits): this refusal comes
		// before the per-inbox put rate.
		actx := ctx
		if src, serr := edgeClientIP(r); serr == nil {
			actx = withAuditSource(ctx, src)
		}
		s.audit(actx, "", "relay_token_invalid")
		writeRelayErr(w, http.StatusUnauthorized, "relay_token_invalid", "unknown relay token")
		return
	}
	if err != nil {
		writeRelayErr(w, http.StatusServiceUnavailable, "unavailable", "relay unavailable")
		return
	}
	switch {
	case in.Revoked:
		writeRelayErr(w, http.StatusUnauthorized, "relay_token_revoked", "the relay inbox was turned off or replaced")
		return
	case !now.Before(in.TokenExpiresAt):
		writeRelayErr(w, http.StatusUnauthorized, "relay_token_expired", "the relay token expired; rotate it from the node")
		return
	case in.AccountStatus != "active":
		writeRelayErr(w, http.StatusForbidden, "relay_account_inactive", "the account is not active")
		return
	}
	// The per-inbox put rate. Fail closed (lane CCP-INT finding D8): with no
	// rate-limit backend the put is refused 503, never served unmetered.
	rate := s.relayPutRate
	if rate <= 0 {
		rate = cloudrelay.PutsPerMinute
	}
	ok, retry, err := s.relayPutLimiter().AllowRateLimit(ctx, relayPutBucket, in.InboxID, rate, time.Minute)
	if err != nil {
		writeRateLimitUnavailable(w)
		return
	}
	if !ok {
		writeRateLimited(w, retry)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, cloudrelay.MaxFrameBytes+1))
	if err != nil {
		writeRelayErr(w, http.StatusBadRequest, "bad_request", "could not read the body")
		return
	}
	if len(body) > cloudrelay.MaxFrameBytes {
		writeRelayErr(w, http.StatusRequestEntityTooLarge, "payload_too_large", "the frame exceeds the relay's size limit")
		return
	}
	keyID, err := cloudrelay.FrameKeyID(body)
	if err != nil {
		// Never stored: the relay takes sealed frames only.
		writeRelayErr(w, http.StatusBadRequest, "relay_not_sealed", "the body is not a sealed relay frame")
		return
	}
	if h := strings.TrimSpace(r.Header.Get(cloudrelay.HeaderKeyID)); h != "" && h != keyID {
		writeRelayErr(w, http.StatusBadRequest, "relay_not_sealed", "the key header and the frame disagree")
		return
	}
	if keyID != in.KeyID {
		writeRelayErr(w, http.StatusConflict, "relay_key_mismatch", "the frame is sealed to another key than this inbox's; update SBO_CLOUD_SESSION_RELAY_KEY")
		return
	}
	id, expires, err := s.store.PutRelayFrame(ctx, in.AccountID, in.InboxID, keyID, body, store.RelayPutLimits{
		MaxPendingFrames: cloudrelay.MaxPendingFrames, MaxPendingBytes: cloudrelay.MaxPendingBytes,
		Retention: cloudrelay.Retention,
	}, now)
	switch {
	case errors.Is(err, store.ErrRelayNoInbox):
		writeRelayErr(w, http.StatusUnauthorized, "relay_token_revoked", "the relay inbox was turned off or replaced")
		return
	case errors.Is(err, store.ErrRelayInboxFull):
		writeRelayErr(w, http.StatusTooManyRequests, "relay_inbox_full", "the relay inbox is full until the node collects it")
		return
	case err != nil:
		s.log.Error("cloudserver/api: relay put", "err", err)
		writeRelayErr(w, http.StatusServiceUnavailable, "unavailable", "frame not stored")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"frame_id": id, "expires_at": expires.UTC().Format(time.RFC3339), "accepted_bytes": len(body),
	})
}
