package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/telemetryweb"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// mountTelemetry registers the lane. The seven device routes (config,
// exchange, ingest, consent, the self view and delete, revoke) are what the
// cloud has served since migration 0042 and mount always, exactly as before
// the private fork's lane merged; the operator kill switch, not the lane
// switch, pauses them. Everything the fork's lane adds (linked machines,
// view tokens, the person's own pages, /machines/) mounts only while
// Options.TelemetryLane is on (SBCI_TELEMETRY_LANE=1): with it off those
// routes are absent (404), what a cloud that never had them answers, and a
// client that asks for them backs off (cmd/observer telemetry_loop.go). Every
// pattern is a literal so retired.go's structural test can read it.
//
// The device key alone authenticates: config and exchange are per-IP capped
// like the other auth-bootstrap endpoints; every device route is behind
// authenticateTelemetry (telemetry token + PoP + per-install replay + cap), a
// credential that never resolves on the account plane and vice versa. A
// view token (telemetry_view.go) and a link code (telemetry_link.go) are
// per-IP capped and pass the failed sign-in guard (telemetryguard.go).
func (s *Server) mountTelemetry(mux *http.ServeMux) {
	mux.Handle("GET /v1/telemetry/config", s.rateLimitIP(http.HandlerFunc(s.handleTelemetryConfig)))
	mux.Handle("POST /v1/telemetry/exchange", s.rateLimitIP(http.HandlerFunc(s.handleTelemetryExchange)))
	mux.Handle("POST /v1/telemetry/ingest", s.authenticateTelemetry(http.HandlerFunc(s.handleTelemetryIngest)))
	mux.Handle("POST /v1/telemetry/consent", s.authenticateTelemetry(http.HandlerFunc(s.handleTelemetryConsent)))
	mux.Handle("GET /v1/telemetry/me", s.authenticateTelemetry(http.HandlerFunc(s.handleTelemetrySelf)))
	mux.Handle("DELETE /v1/telemetry/me", s.authenticateTelemetry(http.HandlerFunc(s.handleTelemetryDelete)))
	mux.Handle("POST /v1/telemetry/revoke", s.authenticateTelemetry(http.HandlerFunc(s.handleTelemetryRevoke)))
	if !s.telemetryLane {
		return
	}

	// Linked machines (telemetry_link.go).
	mux.Handle("GET /v1/telemetry/link", s.authenticateTelemetry(http.HandlerFunc(s.handleLinkState)))
	mux.Handle("POST /v1/telemetry/link", s.authenticateTelemetry(http.HandlerFunc(s.handleLinkIssue)))
	mux.Handle("POST /v1/telemetry/link/join", s.authenticateTelemetry(http.HandlerFunc(s.handleLinkJoin)))
	mux.Handle("DELETE /v1/telemetry/link", s.authenticateTelemetry(http.HandlerFunc(s.handleLinkLeave)))
	mux.Handle("DELETE /v1/telemetry/link/machines/{install}", s.authenticateTelemetry(http.HandlerFunc(s.handleLinkRemove)))
	mux.Handle("POST /v1/link/view", s.rateLimitIP(http.HandlerFunc(s.handleLinkView)))
	mux.Handle("GET /machines", telemetryweb.Machines())
	mux.Handle("GET /machines/", telemetryweb.Machines())

	// View tokens: the install mints, lists and revokes them; the browser
	// reads its own telemetry with one (telemetry_view.go).
	mux.Handle("GET /v1/telemetry/view-tokens", s.authenticateTelemetry(http.HandlerFunc(s.handleViewTokenList)))
	mux.Handle("POST /v1/telemetry/view-tokens", s.authenticateTelemetry(http.HandlerFunc(s.handleViewTokenMint)))
	mux.Handle("DELETE /v1/telemetry/view-tokens", s.authenticateTelemetry(http.HandlerFunc(s.handleViewTokenRevoke)))
	mux.Handle("DELETE /v1/telemetry/view-tokens/{id}", s.authenticateTelemetry(http.HandlerFunc(s.handleViewTokenRevoke)))
	mux.Handle("GET /v1/me/telemetry/scope", s.authView(s.handleUserScope))
	mux.Handle("GET /v1/me/telemetry/overview", s.authView(s.handleUserOverview))
	mux.Handle("GET /v1/me/telemetry/models", s.authView(s.handleUserModels))
	mux.Handle("GET /v1/me/telemetry/errors", s.authView(s.handleUserErrors))
	mux.Handle("GET /v1/me/telemetry/events", s.authView(s.handleUserEvents))
	mux.Handle("GET /v1/me/telemetry/compare", s.authView(s.handleUserCompare))
	mux.Handle("GET /v1/me/telemetry/export", s.authView(s.handleUserExport))
	mux.Handle("GET /v1/me/telemetry/tokens", s.authView(s.handleUserTokens))
	mux.Handle("DELETE /v1/me/telemetry/tokens/{id}", s.authView(s.handleUserTokenRevoke))
	mux.Handle("DELETE /v1/me/telemetry/token", s.authView(s.handleUserTokenRevoke))
	mux.Handle("GET /me/telemetry", telemetryweb.Me())
	mux.Handle("GET /me/telemetry/", telemetryweb.Me())
}

// telemetryFeatures is what GET /v1/telemetry/config lists in "features":
// the optional lane capabilities this server serves. The client offers
// linking and "Open my telemetry" only when they are listed.
var telemetryFeatures = []string{telemetryLinkFeature, telemetryViewFeature}

// telemetryAtoi reads a positive decimal query value, def when absent or
// not a plain number.
func telemetryAtoi(v string, def int) int {
	if v == "" || len(v) > 9 {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

// The pseudonymous baseline-telemetry lane (migration 0160; telemetry plan Step
// 5.2, revised 2026-10-17). A machine proves possession of its cloud device key
// — the same Ed25519 key cloudcred holds for cloud intelligence — with no
// account and no WorkOS sign-in, and receives a short-lived TELEMETRY-ONLY
// token. Every later call carries that token plus a cloudpop proof, exactly
// like the account plane, but the two credentials never cross: a telemetry
// token does not introspect on the account plane (api_tokens) and an account
// token does not introspect here (telemetry_tokens).

// telemetrySigningContext domain-separates the telemetry exchange signature
// from the account exchange (exchangeSigningContext), so a captured telemetry
// exchange can never be replayed as an account exchange or the reverse. The
// client side (the node's telemetry egress) signs exactly these bytes.
const telemetrySigningContext = "sbo-telemetry-exchange.v1"

func telemetrySigningInput(nonce string, pub ed25519.PublicKey) []byte {
	return []byte(telemetrySigningContext + "\n" + nonce + "\n" + base64.RawURLEncoding.EncodeToString(pub))
}

// defaultTelemetryNewInstallsPerHour bounds first-sight installs service-wide.
const defaultTelemetryNewInstallsPerHour = 1000

// telemetryExportLimit caps the rows GET /v1/telemetry/me?full=1 returns.
const telemetryExportLimit = 100000

// telemetryInstallCap resolves Options.TelemetryNewInstallsPerHour: 0 ⇒ the
// SBCI_TELEMETRY_NEW_INSTALLS_PER_HOUR env value (else the default); negative ⇒
// no cap.
func telemetryInstallCap(opt int) int {
	switch {
	case opt < 0:
		return 0
	case opt > 0:
		return opt
	}
	if v := os.Getenv("SBCI_TELEMETRY_NEW_INSTALLS_PER_HOUR"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return n
		}
	}
	return defaultTelemetryNewInstallsPerHour
}

type telemetryPrincipalKey struct{}

// telemetryPrincipal is the verified install behind a telemetry request.
type telemetryPrincipal struct {
	InstallID  string
	Tier       string
	DeepDigest string
}

func telemetryPrincipalFrom(ctx context.Context) (telemetryPrincipal, bool) {
	p, ok := ctx.Value(telemetryPrincipalKey{}).(telemetryPrincipal)
	return p, ok
}

type telemetryExchangeRequest struct {
	DevicePublicKey string `json:"device_public_key"` // base64url, raw 32 bytes
	Nonce           string `json:"nonce"`
	Signature       string `json:"signature"` // base64url Ed25519 over telemetrySigningInput
	// NoCreate asks the server not to register this device key if it has
	// never seen it: a client reading or deleting its own data sets it, so
	// asking never creates what it asks about (404 not_registered instead).
	NoCreate bool `json:"no_create,omitempty"`
}

type telemetryExchangeResponse struct {
	Token           string `json:"telemetry_token"`
	InstallID       string `json:"install_id"`
	Thumbprint      string `json:"thumbprint"`
	Tier            string `json:"tier"`
	ExpiresAt       string `json:"expires_at"`
	ContractVersion string `json:"contract_version"`
}

// handleTelemetryExchange verifies the device's signature over a fresh nonce
// and mints a telemetry token. No broker identity: the device key IS the
// identity, and the install id is derived from its thumbprint server-side.
func (s *Server) handleTelemetryExchange(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req telemetryExchangeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	pub, err := base64.RawURLEncoding.DecodeString(req.DevicePublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid device public key")
		return
	}
	sig, err := base64.RawURLEncoding.DecodeString(req.Signature)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid signature encoding")
		return
	}
	if req.Nonce == "" || !ed25519.Verify(ed25519.PublicKey(pub), telemetrySigningInput(req.Nonce, pub), sig) {
		s.audit(ctx, "", "telemetry_exchange_bad_signature")
		writeErr(w, http.StatusUnauthorized, "unauthorized", "device signature invalid")
		return
	}
	// While the kill switch is engaged no new install is created: an install
	// the server already holds may still exchange (to read, delete or revoke
	// its data), but a new device key waits until telemetry resumes. A switch
	// that cannot be read counts as engaged.
	paused, perr := s.store.TelemetryPaused(ctx)
	if perr != nil {
		s.log.Error("cloudserver/api: telemetry kill switch", "err", perr)
		paused = true
	}
	res, err := s.store.TelemetryExchange(ctx, store.TelemetryExchangeInput{
		PublicKey:          pub,
		RawNonce:           req.Nonce,
		NewInstallsPerHour: s.telemetryNewInstallsPerHour,
		NoCreate:           req.NoCreate || paused,
		Now:                s.now(),
	})
	switch {
	case errors.Is(err, store.ErrTelemetryInstallUnknown) && req.NoCreate:
		writeErr(w, http.StatusNotFound, "not_registered", "this device key holds no telemetry install")
		return
	case errors.Is(err, store.ErrTelemetryInstallUnknown):
		w.Header().Set("Retry-After", "3600")
		writeErr(w, http.StatusServiceUnavailable, "telemetry_paused", "telemetry is paused; no new installs are created")
		return
	case errors.Is(err, store.ErrNonceInvalid):
		writeErr(w, http.StatusUnauthorized, "nonce_invalid", "nonce invalid, expired, or already used")
		return
	case errors.Is(err, store.ErrTelemetryInstallRevoked):
		writeErr(w, http.StatusForbidden, "install_revoked", "this install was revoked; create a new device key")
		return
	case errors.Is(err, store.ErrTelemetryInstallCap):
		w.Header().Set("Retry-After", "3600")
		writeErr(w, http.StatusTooManyRequests, "install_cap", "too many new installs right now; retry later")
		return
	case err != nil:
		s.log.Error("cloudserver/api: telemetry exchange", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "exchange failed")
		return
	}
	// The stored tier as it is with the lane off (the answer before the lane
	// merged); read at the lane's ceiling with it on.
	tier := res.Tier
	if s.telemetryLane {
		tier = s.telemetryCeiling(res.Tier)
	}
	writeJSON(w, http.StatusOK, telemetryExchangeResponse{
		Token:           res.Token,
		InstallID:       res.InstallID,
		Thumbprint:      res.Thumbprint,
		Tier:            tier,
		ExpiresAt:       res.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
		ContractVersion: contract.Version,
	})
}

// authenticateTelemetry mirrors authenticate for the pseudonymous lane: per-IP cap
// → telemetry token introspection → cloudpop proof bound to the install's
// device key → per-install cap → per-install jti replay. Fails closed (401).
func (s *Server) authenticateTelemetry(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		now := s.now()

		if s.rl != nil && s.rl.ip != nil && s.rl.ip.limit > 0 {
			key, err := rateLimitKey(r)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "invalid_client_ip", "could not determine the client IP")
				return
			}
			ok, retry, err := s.rl.ip.allowContext(ctx, key)
			if err != nil {
				s.log.Error("cloudserver/api: IP rate limiter", "err", err)
				writeRateLimitUnavailable(w)
				return
			}
			if !ok {
				writeRateLimited(w, retry)
				return
			}
		}

		token := bearerToken(r)
		if token == "" {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "missing bearer token")
			return
		}
		p, err := s.store.IntrospectTelemetryToken(ctx, token, now)
		if err != nil || !p.Valid {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid or expired telemetry token")
			return
		}

		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err != nil {
			writeErr(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body too large")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))

		res, err := s.pop.Verify(PoPRequest{
			ProofHeader:     r.Header.Get(headerPoP),
			Method:          r.Method,
			URL:             s.externalBaseURL + r.URL.EscapedPath(),
			Body:            body,
			AccessToken:     token,
			DevicePublicKey: p.PublicKey,
			Now:             now,
			MaxAge:          s.clockSkew,
			MaxSkew:         s.clockSkew,
		})
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "proof-of-possession failed")
			return
		}

		if s.rl != nil && s.rl.telemetry != nil && s.rl.telemetry.limit > 0 {
			ok, retry, err := s.rl.telemetry.allowContext(ctx, p.InstallID)
			if err != nil {
				s.log.Error("cloudserver/api: telemetry rate limiter", "err", err)
				writeRateLimitUnavailable(w)
				return
			}
			if !ok {
				writeRateLimited(w, retry)
				return
			}
		}

		replay, err := s.store.RecordTelemetryJTI(ctx, p.InstallID, res.JTI, res.JTIExpiry, now)
		if err != nil {
			s.log.Error("cloudserver/api: telemetry jti record failed", "err", err)
			writeErr(w, http.StatusInternalServerError, "internal", "replay check failed")
			return
		}
		if replay {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "proof replay detected")
			return
		}

		ctx = context.WithValue(ctx, telemetryPrincipalKey{}, telemetryPrincipal{
			InstallID: p.InstallID, Tier: p.Tier, DeepDigest: p.DeepDigest,
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// telemetryRefusal maps a contract validation error to its closed-vocabulary
// reason (the contract's own error texts).
func telemetryRefusal(err error) string {
	for _, known := range []error{contract.ErrBadSchema, contract.ErrUnknownVersion, contract.ErrConsentMissing} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return "bad_schema"
}

// handleTelemetryIngest admits one contract envelope for the verified install.
func (s *Server) handleTelemetryIngest(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, ok := telemetryPrincipalFrom(ctx)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no telemetry principal")
		return
	}
	paused, err := s.store.TelemetryPaused(ctx)
	if err != nil {
		s.log.Error("cloudserver/api: telemetry kill switch", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not read the telemetry switch")
		return
	}
	if paused {
		w.Header().Set("Retry-After", "3600")
		writeErr(w, http.StatusServiceUnavailable, "telemetry_paused", "telemetry ingest is paused")
		return
	}

	raw, _ := io.ReadAll(r.Body) // bounded by the middleware
	body := raw
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			s.refuseTelemetry(ctx, w, p.InstallID, "bad_schema", len(raw), http.StatusBadRequest, "body is not gzip")
			return
		}
		body, err = io.ReadAll(io.LimitReader(gz, contract.MaxUncompressedBytes+1))
		if err != nil {
			s.refuseTelemetry(ctx, w, p.InstallID, "bad_schema", len(raw), http.StatusBadRequest, "gzip read failed")
			return
		}
	}
	if len(body) > contract.MaxUncompressedBytes {
		s.refuseTelemetry(ctx, w, p.InstallID, "too_large", len(raw), http.StatusRequestEntityTooLarge, "envelope over the contract size cap")
		return
	}

	var env contract.Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		s.refuseTelemetry(ctx, w, p.InstallID, "bad_json", len(raw), http.StatusBadRequest, "invalid JSON envelope")
		return
	}
	if err := contract.ValidateEnvelope(&env); err != nil {
		reason := telemetryRefusal(err)
		s.refuseTelemetry(ctx, w, p.InstallID, reason, len(raw), http.StatusBadRequest, err.Error())
		return
	}
	// The envelope's install must be the token's install: a valid token never
	// writes for another install (ValidateEnvelope already pins every event's
	// install_id to the envelope's).
	if env.InstallID != p.InstallID {
		s.refuseTelemetry(ctx, w, p.InstallID, "install_mismatch", len(raw), http.StatusForbidden, "envelope install_id does not match the token's install")
		return
	}
	tier := s.telemetryCeiling(p.Tier)
	for i := range env.Events {
		if !contract.TierAllows(tier, env.Events[i].Event) {
			s.refuseTelemetry(ctx, w, p.InstallID, contract.ErrConsentMissing.Error(), len(raw), http.StatusForbidden,
				"event "+env.Events[i].Event+" is not admitted at tier "+tier)
			return
		}
	}

	res, err := s.store.IngestTelemetry(ctx, p.InstallID, &env, s.now())
	switch {
	case errors.Is(err, store.ErrTelemetryBatchForeign):
		s.refuseTelemetry(ctx, w, p.InstallID, "batch_conflict", len(raw), http.StatusConflict, "batch_uuid belongs to another install")
		return
	case err != nil:
		s.log.Error("cloudserver/api: telemetry ingest", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "ingest failed")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// refuseTelemetry records a content-free quarantine row (reason + size, never
// the body) and answers with the same reason as the error code.
func (s *Server) refuseTelemetry(ctx context.Context, w http.ResponseWriter, installID, reason string, n, status int, msg string) {
	if err := s.store.QuarantineTelemetry(ctx, installID, reason, n); err != nil {
		s.log.Warn("cloudserver/api: telemetry quarantine write failed", "err", err)
	}
	writeErr(w, status, reason, msg)
}

type telemetryConsentRequest struct {
	Tier       string `json:"tier"`
	DeepDigest string `json:"deep_digest,omitempty"`
}

// handleTelemetryConsent records the install's consented tier (the one sharing
// ladder's telemetry rung). Deep needs the digest of the deep disclosure the
// client showed; lowering below deep purges deep-only events.
func (s *Server) handleTelemetryConsent(w http.ResponseWriter, r *http.Request) {
	p, ok := telemetryPrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no telemetry principal")
		return
	}
	var req telemetryConsentRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if s.telemetryLane && contract.ValidTier(req.Tier) && !contract.TierCovers(s.telemetryMaxTier, req.Tier) {
		writeErr(w, http.StatusForbidden, "tier_above_ceiling", "this server admits installs up to "+s.telemetryMaxTier)
		return
	}
	purged, err := s.store.SetTelemetryTier(r.Context(), p.InstallID, req.Tier, req.DeepDigest)
	switch {
	case errors.Is(err, store.ErrTelemetryBadTier):
		writeErr(w, http.StatusBadRequest, "bad_tier", "unknown tier, or deep without the disclosure digest")
		return
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "install not found")
		return
	case err != nil:
		s.log.Error("cloudserver/api: telemetry consent", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "consent update failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tier":               contract.EffectiveTier(req.Tier),
		"deep_events_purged": purged,
		"contract_version":   contract.Version,
		"install_id":         p.InstallID,
	})
}

// handleTelemetrySelf is the install's own view (API only, plan 1b). full=1
// returns every stored event as well (the export).
func (s *Server) handleTelemetrySelf(w http.ResponseWriter, r *http.Request) {
	p, ok := telemetryPrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no telemetry principal")
		return
	}
	full := r.URL.Query().Get("full") == "1"
	v, err := s.store.TelemetrySelfView(r.Context(), p.InstallID, full, telemetryExportLimit)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "install not found")
		return
	case err != nil:
		s.log.Error("cloudserver/api: telemetry self view", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "self view failed")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// handleTelemetryDelete removes everything held for the install, with counts.
func (s *Server) handleTelemetryDelete(w http.ResponseWriter, r *http.Request) {
	p, ok := telemetryPrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no telemetry principal")
		return
	}
	d, err := s.store.DeleteTelemetryInstall(r.Context(), p.InstallID)
	if err != nil {
		s.log.Error("cloudserver/api: telemetry delete", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "delete failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"install_id": p.InstallID, "deleted": d})
}

// handleTelemetryRevoke is the rotation step: the install and its tokens are
// revoked server-side first; the client then discards its device key.
func (s *Server) handleTelemetryRevoke(w http.ResponseWriter, r *http.Request) {
	p, ok := telemetryPrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "no telemetry principal")
		return
	}
	if err := s.store.RevokeTelemetryInstall(r.Context(), p.InstallID, s.now()); err != nil {
		s.log.Error("cloudserver/api: telemetry revoke", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "revoke failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"install_id": p.InstallID, "revoked": true})
}

// telemetryCeilingTier normalizes Options.TelemetryMaxTier: baseline unless
// it names a contract tier.
func telemetryCeilingTier(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || !contract.ValidTier(v) {
		return contract.TierBaseline
	}
	return contract.EffectiveTier(v)
}

// telemetryCeiling caps an install's stored tier at the server's ceiling
// (as observer_reporter's ceiling): an install that consented higher under
// another ceiling is read at this one. The ceiling is the lane's: with the
// lane off the tier is the stored one, as before the lane merged.
func (s *Server) telemetryCeiling(tier string) string {
	tier = contract.EffectiveTier(tier)
	if !s.telemetryLane || contract.TierCovers(s.telemetryMaxTier, tier) {
		return tier
	}
	return s.telemetryMaxTier
}

// handleTelemetryConfig is the public posture read: the contract version the
// server speaks and the highest tier it currently admits ("off" while the
// operator kill switch is active). It returns no install data.
func (s *Server) handleTelemetryConfig(w http.ResponseWriter, r *http.Request) {
	paused, err := s.store.TelemetryPaused(r.Context())
	if err != nil {
		s.log.Error("cloudserver/api: telemetry kill switch", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not read the telemetry switch")
		return
	}
	// With the lane off the answer is the one this route gave before the lane
	// merged (deep, no features); the lane brings its ceiling and lists what
	// it serves.
	maxTier := contract.TierDeep
	if s.telemetryLane {
		maxTier = s.telemetryMaxTier
	}
	if paused {
		maxTier = contract.TierOff
	}
	body := map[string]any{
		"contract_version": contract.Version,
		"max_tier":         maxTier,
		"paused":           paused,
		"default_tier":     contract.TierBaseline,
	}
	if s.telemetryLane {
		body["features"] = telemetryFeatures
	}
	writeJSON(w, http.StatusOK, body)
}
