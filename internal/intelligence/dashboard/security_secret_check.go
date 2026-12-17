//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_secret_check.go serves a secret finding's "Check if this still
// works" button (component security.secret-check, security gap closure plan
// lane S9): the state the drawer needs, the one-time accept, and one check
// a person started. Both writes need the confirm token, and guard rule R-165
// keeps an agent from sending either. The dashboard never sees the value:
// the injected seam reads it, sends it and returns only the verdict.

// securitySecretCheckBodyMax bounds a POST body.
const securitySecretCheckBodyMax = 4 << 10

// handleSecuritySecretCheck serves GET /api/security/secret-check.
func (s *Server) handleSecuritySecretCheck(w http.ResponseWriter, r *http.Request) {
	seam := s.opts.SecuritySecretCheck
	if seam == nil || seam.State == nil {
		writeCompiledOut(w, "security.secret-check")
		return
	}
	writeJSON(w, seam.State(r.Context()))
}

// securitySecretCheckErrRows map the seam's refusals to their status,
// walked top-down; anything else is a 500.
var securitySecretCheckErrRows = []struct {
	err    error
	status int
	code   string
}{
	{dashapi.ErrSecretCheckNotSelected, http.StatusNotFound, "not_selected"},
	{dashapi.ErrSecretCheckOrgOff, http.StatusForbidden, "org_not_allowed"},
	{dashapi.ErrSecretCheckNotAccepted, http.StatusConflict, "accept_required"},
	{dashapi.ErrSecretCheckBadFinding, http.StatusUnprocessableEntity, "bad_finding"},
	{dashapi.ErrSecretCheckBadIssuer, http.StatusUnprocessableEntity, "bad_issuer"},
	{dashapi.ErrSecretCheckBusy, http.StatusConflict, "busy"},
}

func writeSecretCheckErr(w http.ResponseWriter, err error) {
	for _, row := range securitySecretCheckErrRows {
		if errors.Is(err, row.err) {
			body := map[string]string{"error": row.code, "detail": err.Error()}
			var need dashapi.SecretCheckAcceptNeeded
			if errors.As(err, &need) {
				body["issuer"] = need.Issuer
			}
			writeJSONStatus(w, row.status, body)
			return
		}
	}
	writeErr(w, err)
}

// secretCheckPost checks the method, the confirm token and the seam.
func (s *Server) secretCheckPost(w http.ResponseWriter, r *http.Request) (*dashapi.SecuritySecretCheck, bool) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, false
	}
	if !requireConfirmToken(w, r) {
		return nil, false
	}
	seam := s.opts.SecuritySecretCheck
	if seam == nil || seam.Accept == nil || seam.Run == nil {
		writeCompiledOut(w, "security.secret-check")
		return nil, false
	}
	return seam, true
}

// handleSecuritySecretCheckAccept serves POST
// /api/security/secret-check/accept: records one issuer's one-time accept.
func (s *Server) handleSecuritySecretCheckAccept(w http.ResponseWriter, r *http.Request) {
	seam, ok := s.secretCheckPost(w, r)
	if !ok {
		return
	}
	var req dashapi.SecretCheckAcceptRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securitySecretCheckBodyMax)).Decode(&req); err != nil || req.Issuer == "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad_body"})
		return
	}
	if err := seam.Accept(r.Context(), req); err != nil {
		writeSecretCheckErr(w, err)
		return
	}
	writeJSON(w, seam.State(r.Context()))
}

// handleSecuritySecretCheckRun serves POST /api/security/secret-check/run:
// one check of one open secret finding.
func (s *Server) handleSecuritySecretCheckRun(w http.ResponseWriter, r *http.Request) {
	seam, ok := s.secretCheckPost(w, r)
	if !ok {
		return
	}
	var req dashapi.SecretCheckRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securitySecretCheckBodyMax)).Decode(&req); err != nil || req.FindingID == "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad_body"})
		return
	}
	res, err := seam.Run(r.Context(), req)
	if err != nil {
		writeSecretCheckErr(w, err)
		return
	}
	writeJSON(w, res)
}

// securitySecretLive is the set of listed secret findings whose last check
// said the key still works. A failed read leaves the list unmarked rather
// than failing the page.
func securitySecretLive(ctx context.Context, st *store.Store, fs []secfinding.Finding) map[string]bool {
	var ids []string
	for _, f := range fs {
		if f.Category == policy.FindingSecret {
			ids = append(ids, f.ID)
		}
	}
	out := map[string]bool{}
	if len(ids) == 0 {
		return out
	}
	checks, err := st.SecSecretChecksFor(ctx, ids)
	if err != nil {
		return out
	}
	for id, c := range checks {
		out[id] = c.Verdict == "works"
	}
	return out
}

// securityLiveFirst moves the findings that still work to the front,
// keeping every other order (the ranked list's own order is a Go sort, so
// the store's leading key is applied again here).
func securityLiveFirst(fs []secfinding.Finding, live map[string]bool) []secfinding.Finding {
	slices.SortStableFunc(fs, func(a, b secfinding.Finding) int {
		switch {
		case live[a.ID] == live[b.ID]:
			return 0
		case live[a.ID]:
			return -1
		}
		return 1
	})
	return fs
}
