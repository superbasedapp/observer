package api

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/connectflow"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// renew.go is POST /v1/auth/renew: a browser-connected machine's sign-in
// renewal (RELAY-LT-1, decision log L-450; docs/cloud-intelligence.md
// "Sign-in kinds and renewal"; docs/security.md CLOUD-RENEW-1).
//
// The connect flow signs a machine in with a one-hour API token and no WorkOS
// material, so before this route nothing could mint it a new token: every
// daemon-driven cloud call (the relay pull, sync, enrich) stopped an hour
// after a browser sign-in. Here the machine presents its stored token,
// expired or not, as the bearer, with a fresh proof of possession (cloudpop,
// SBO-PoP) by the device key that token is bound to, and receives a fresh
// token of the same lifetime and scope: the same api_tokens row shape, the
// same device, the same TTL as the exchange.
//
// Order, each step answering before the next runs:
//
//  1. the operator switch (SBCI_DEVICE_RENEW_IDLE=off): 503;
//  2. the per-IP cap (rateLimitIP, around the route);
//  3. a missing bearer is 401 renewal_bearer_missing (never kept by a node);
//  4. the bearer must name a token the cloud knows (an expired or revoked
//     one included, which the bootstrap introspection answers) AND the
//     proof must verify against THAT token's device key, bound to this URL,
//     method, body and token: an expired token alone is never enough. Both
//     refusals give the same 401 renewal_proof_failed, so an unproven
//     caller learns nothing about which tokens exist;
//  5. the per-device renewal cap (RateLimitConfig.RenewPerWindow);
//  6. the proof's jti is single-use (the account's replay cache);
//  7. store.RenewDeviceToken reads the token, device and account in one
//     transaction and connectflow.RenewDecision decides: a disconnected
//     machine, a suspended or closed account, a non-renewable token (a
//     WorkOS or --dev-token sign-in), a signed-out token, or a machine
//     idle past the limit is refused; a grant consumes the presented token
//     and mints its successor in that same transaction.
//
// Every renewal and every refusal writes an audit row. The refusal codes are
// distinct from the authenticated surface's "unauthorized", so the node's
// self-heal can never mistake a refused renewal for a token to renew.

// renewalUnavailableMessage is the 503's message while renewal is off.
const renewalUnavailableMessage = "sign-in renewal is turned off on this superbased cloud; sign in again"

// renewRefusalAnswer is how the API answers one refusing verdict.
type renewRefusalAnswer struct {
	verdict connectflow.RenewVerdict
	status  int
	message string
}

// renewRefusalAnswers are the refusals, one row per refusing verdict; the
// verdict is also the error code. TestRenewRefusalsCoverEveryVerdict keeps it
// in step with connectflow.
var renewRefusalAnswers = []renewRefusalAnswer{
	{connectflow.RenewAccountClosed, http.StatusForbidden, "this superbased account is closed"},
	{connectflow.RenewAccountSuspended, http.StatusForbidden, "this superbased account is suspended"},
	{connectflow.RenewDeviceRevoked, http.StatusForbidden, "this machine was disconnected from the account; connect it again"},
	{connectflow.RenewAlreadyRenewed, http.StatusConflict, "this sign-in was already renewed; use the token the renewal returned"},
	{connectflow.RenewSignInRevoked, http.StatusForbidden, "this sign-in was revoked; sign in again"},
	{connectflow.RenewNotOffered, http.StatusForbidden, "this sign-in is not renewed through the device key; sign in again"},
	{connectflow.RenewIdleExpired, http.StatusForbidden, "this machine was not used for longer than the renewal idle limit; sign in again"},
}

// renewIdle is the effective idle limit.
func (s *Server) renewIdleLimit() time.Duration {
	switch {
	case s.renewIdle <= 0:
		return connectflow.DefaultRenewIdle
	case s.renewIdle > connectflow.MaxRenewIdle:
		return connectflow.MaxRenewIdle
	}
	return s.renewIdle
}

// renewTerms stamps the renewal terms on a delivered sign-in or a renewal
// answer: renewable and the idle limit, or nothing while renewal is off.
func (s *Server) renewTerms(r *exchangeResponse) {
	if s.renewOff {
		return
	}
	r.Renewable = true
	r.RenewIdleSeconds = int64(s.renewIdleLimit() / time.Second)
}

// writeRenewProofRefused is the one answer for an unknown token and a failed
// proof (L1): the message is the authenticated surface's, so the node's
// clock-corrected re-send (cloudclient.IsProofRejected) applies, and the node
// does not keep it as an ended sign-in.
func writeRenewProofRefused(w http.ResponseWriter) {
	writeErr(w, http.StatusUnauthorized, "renewal_proof_failed", "proof-of-possession failed")
}

// handleRenew is POST /v1/auth/renew.
func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	if ip, err := edgeClientIP(r); err == nil {
		ctx = withAuditSource(ctx, ip)
	}
	now := s.now()

	if s.renewOff {
		s.audit(ctx, "", "device_renew_unavailable")
		writeErr(w, http.StatusServiceUnavailable, "renewal_unavailable", renewalUnavailableMessage)
		return
	}

	token := bearerToken(r)
	if token == "" {
		// A distinct code the node never keeps: a proxy that strips
		// Authorization must not end the machine's sign-in.
		s.audit(ctx, "", "device_renew_bearer_missing")
		writeErr(w, http.StatusUnauthorized, "renewal_bearer_missing", "the renewal request carried no sign-in")
		return
	}
	p, err := s.store.IntrospectToken(ctx, token, now)
	if errors.Is(err, store.ErrNotFound) {
		// The same answer as a failed proof, so an unproven caller cannot
		// tell a token this cloud knows from one it does not.
		s.audit(ctx, "", "device_renew_token_unknown")
		writeRenewProofRefused(w)
		return
	}
	if err != nil {
		s.log.Error("cloudserver/api: renew introspect", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not renew the sign-in")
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
		// Rate-limited per source (auditRowLimits): anyone holding a leaked
		// old token must not be able to fill its account's audit log.
		s.audit(ctx, p.AccountID, "device_renew_pop_failed")
		writeRenewProofRefused(w)
		return
	}

	if s.rl != nil && s.rl.renew != nil {
		ok, retry, err := s.rl.renew.allowContext(ctx, p.DeviceID)
		if err != nil {
			s.log.Error("cloudserver/api: renew rate limiter", "err", err)
			writeRateLimitUnavailable(w)
			return
		}
		if !ok {
			s.audit(ctx, p.AccountID, "device_renew_rate_limited")
			writeRateLimited(w, retry)
			return
		}
	}

	replay, err := s.store.RecordJTI(ctx, p.AccountID, res.JTI, res.JTIExpiry, now)
	if err != nil {
		s.log.Error("cloudserver/api: renew jti replay record", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "replay check failed")
		return
	}
	if replay {
		s.audit(ctx, p.AccountID, "device_renew_replay")
		writeErr(w, http.StatusUnauthorized, "renewal_proof_replayed", "proof replay detected")
		return
	}

	out, err := s.store.RenewDeviceToken(ctx, store.RenewInput{
		AccountID: p.AccountID, TokenID: p.TokenID, DeviceID: p.DeviceID,
		TokenTTL: s.tokenTTL, IdleLimit: s.renewIdleLimit(), Now: now,
	})
	if errors.Is(err, store.ErrNotFound) {
		s.audit(ctx, p.AccountID, "device_renew_token_unknown")
		writeErr(w, http.StatusUnauthorized, "renewal_token_unknown", "this superbased cloud does not know this sign-in; sign in again")
		return
	}
	if err != nil {
		s.log.Error("cloudserver/api: renew", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not renew the sign-in")
		return
	}
	if !out.Verdict.Grants() || out.Token == nil {
		s.renewRefused(w, r, p.AccountID, out.Verdict)
		return
	}
	if out.Verdict == connectflow.RenewRepeat {
		s.audit(ctx, p.AccountID, "device_token_renewed_repeat")
	} else {
		s.audit(ctx, p.AccountID, "device_token_renewed")
	}
	resp := exchangeResponse{
		Token: out.Token.Token, AccountID: out.Token.AccountID, DeviceID: out.Token.DeviceID,
		Thumbprint: out.Token.Thumbprint, ExpiresAt: out.Token.ExpiresAt.UTC().Format(time.RFC3339),
	}
	s.renewTerms(&resp)
	writeJSON(w, http.StatusOK, resp)
}

// renewRefused answers a refusing verdict from renewRefusalAnswers, with its
// audit row.
func (s *Server) renewRefused(w http.ResponseWriter, r *http.Request, accountID string, v connectflow.RenewVerdict) {
	s.audit(r.Context(), accountID, "device_renew_refused_"+string(v))
	for _, a := range renewRefusalAnswers {
		if a.verdict == v {
			writeErr(w, a.status, string(v), a.message)
			return
		}
	}
	writeErr(w, http.StatusForbidden, string(v), "this sign-in cannot be renewed; sign in again")
}
