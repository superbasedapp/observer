package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/credits"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
)

// portal_credits.go is the portal's own wallet (Billing page, "Usage
// credits"; docs/credits-billing.md "Portal"): the view, the spend cap and
// a card or top-up session. Session-cookie auth; the mutations carry the
// portal's double-submit CSRF like every portal mutation (portalAuth).

// UsageCredits is the usage credits service as the API uses it: the Paddle
// events it takes, the account deletion's final charge, and the portal's
// Usage credits page. The service itself (creditsvc) is private, so the
// answers it serves are opaque JSON values here.
type UsageCredits interface {
	// PaddleIntake takes a verified Paddle event; handled is false when the
	// event is not usage credits'.
	PaddleIntake(ctx context.Context, body []byte) (handled bool, err error)
	// FinalChargePreview is what deleting the account would charge now.
	FinalChargePreview(ctx context.Context, accountID string) (int64, error)
	// PortalPage is the portal's Usage credits view.
	PortalPage(ctx context.Context, accountID string) (any, error)
	// PortalCheckout starts a card or top-up session.
	PortalCheckout(ctx context.Context, accountID, purpose string, cents int64, returnURL string) (any, error)
	SetPortalCap(ctx context.Context, accountID string, cents int64) error
	SetPortalAutoTopUpOn(ctx context.Context, accountID string) error
}

// mountBillingUpstreamFn mounts the partner billing API. A build without it
// (the public tree) keeps this default, which mounts nothing.
var mountBillingUpstreamFn = func(*Server, *http.ServeMux) {}

func (s *Server) mountPortalCredits(mux *http.ServeMux) {
	mux.Handle("GET /portal/api/credits", s.portalAuth(http.HandlerFunc(s.handlePortalCredits)))
	mux.Handle("PUT /portal/api/credits/cap", s.portalAuth(http.HandlerFunc(s.handlePortalCreditsCap)))
	mux.Handle("POST /portal/api/credits/session", s.portalAuth(http.HandlerFunc(s.handlePortalCreditsSession)))
	mux.Handle("POST /portal/api/credits/auto-topup", s.portalAuth(http.HandlerFunc(s.handlePortalCreditsAutoTopUp)))
}

// handlePortalCreditsAutoTopUp turns auto top-up on again after a declined
// one turned it off.
func (s *Server) handlePortalCreditsAutoTopUp(w http.ResponseWriter, r *http.Request) {
	if !s.creditsConfigured(w) {
		return
	}
	p, _ := portalPrincipalFrom(r.Context())
	if err := s.credits.SetPortalAutoTopUpOn(r.Context(), p.AccountID); err != nil {
		s.writeCredits(w, 0, nil, err)
		return
	}
	s.audit(r.Context(), p.AccountID, "credits_auto_topup_on")
	view, err := s.credits.PortalPage(r.Context(), p.AccountID)
	s.writeCredits(w, http.StatusOK, view, err)
}

func (s *Server) creditsConfigured(w http.ResponseWriter) bool {
	if s.credits == nil {
		writeErr(w, http.StatusNotImplemented, "credits_not_configured", "usage credits are not configured on this deployment")
		return false
	}
	return true
}

func (s *Server) handlePortalCredits(w http.ResponseWriter, r *http.Request) {
	if !s.creditsConfigured(w) {
		return
	}
	p, _ := portalPrincipalFrom(r.Context())
	w.Header().Set("Cache-Control", "no-store")
	view, err := s.credits.PortalPage(r.Context(), p.AccountID)
	s.writeCredits(w, http.StatusOK, view, err)
}

func (s *Server) handlePortalCreditsCap(w http.ResponseWriter, r *http.Request) {
	if !s.creditsConfigured(w) {
		return
	}
	p, _ := portalPrincipalFrom(r.Context())
	var req struct {
		CapCents *int64 `json:"capCents"`
	}
	if !readSmallJSON(w, r, &req) {
		return
	}
	if req.CapCents == nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "capCents is required")
		return
	}
	if err := s.credits.SetPortalCap(r.Context(), p.AccountID, *req.CapCents); err != nil {
		s.writeCredits(w, 0, nil, err)
		return
	}
	s.audit(r.Context(), p.AccountID, "credits_cap_set")
	view, err := s.credits.PortalPage(r.Context(), p.AccountID)
	s.writeCredits(w, http.StatusOK, view, err)
}

func (s *Server) handlePortalCreditsSession(w http.ResponseWriter, r *http.Request) {
	if !s.creditsConfigured(w) {
		return
	}
	p, _ := portalPrincipalFrom(r.Context())
	var req struct {
		Purpose     string `json:"purpose"`
		AmountCents int64  `json:"amountCents"`
	}
	if !readSmallJSON(w, r, &req) {
		return
	}
	ret := ""
	if s.portalBaseURL != "" {
		ret = s.portalBaseURL + "/billing?credits=" + req.Purpose
	}
	out, err := s.credits.PortalCheckout(r.Context(), p.AccountID, req.Purpose, req.AmountCents, ret)
	if err == nil {
		event := "credits_session_card"
		if req.Purpose == "topup" {
			event = "credits_session_topup"
		}
		s.audit(r.Context(), p.AccountID, event)
	}
	s.writeCredits(w, http.StatusCreated, out, err)
}

type creditsRefusalBody struct {
	Code   string `json:"code"`
	Error  string `json:"error"`
	Expect int64  `json:"expect,omitempty"`
}

// writeCredits writes a credits result or its refusal.
func (s *Server) writeCredits(w http.ResponseWriter, status int, v any, err error) {
	var ref *credits.Refusal
	switch {
	case err == nil:
		writeJSON(w, status, v)
	case errors.As(err, &ref):
		writeJSON(w, ref.Status, creditsRefusalBody{Code: ref.Code, Error: ref.Msg, Expect: ref.Expect})
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "not found")
	default:
		s.log.Error("cloudserver/api: credits", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "the billing service failed; retry")
	}
}
