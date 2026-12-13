//go:build !sbo_omit_security

package dashboard

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// security_assess_box_install.go is the box assessment dialog's guided install of the
// app scan's program, nuclei (the dialog's other installs reuse the code rules' and
// the IaC engines' own routes):
//
//   - GET /api/security/dast/nuclei: the pin a download fetches, whether the verified
//     program is on this machine, the install job's state and, on a machine that may
//     not download it, why; plus the confirm token.
//   - POST /api/security/dast/nuclei {sha256}: the person's accept of the pin the
//     dialog showed. It starts the download in the background (a pin that changed is
//     refused, 409, with the current one); the dialog polls GET until it ends.
//
// Owner-local (CapabilityLocal) and denied to an agent by R-165 (the /api/security/dast
// prefix), so the accept is always a person's.

// securityAssessBoxNucleiJS is the route's answer.
type securityAssessBoxNucleiJS struct {
	Status       dashapi.BoxNucleiStatus `json:"status"`
	ConfirmToken string                  `json:"confirm_token,omitempty"`
}

func (s *Server) handleSecurityAssessBoxNuclei(w http.ResponseWriter, r *http.Request) {
	b := s.boxSeam()
	if b == nil || b.NucleiStatus == nil || b.InstallNuclei == nil {
		writeSecurityAssessRefusal(w, http.StatusServiceUnavailable, "", codeBoxUnavailable, boxUnavailableWords)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, securityAssessBoxNucleiJS{Status: b.NucleiStatus(r.Context()), ConfirmToken: setConfirmCookie(w, r)})
	case http.MethodPost:
		if !requireConfirmToken(w, r) {
			return
		}
		var body struct {
			SHA256 string `json:"sha256"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "bad request body", http.StatusBadRequest)
			return
		}
		if err := b.InstallNuclei(r.Context(), body.SHA256); err != nil {
			var changed *dashapi.BoxNucleiPinChanged
			if errors.As(err, &changed) {
				writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "pin_changed", "message": changed.Error(), "sha256": changed.SHA256})
				return
			}
			writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "install_refused", "message": secassess.CleanText(err.Error(), 400)})
			return
		}
		writeJSON(w, securityAssessBoxNucleiJS{Status: b.NucleiStatus(r.Context())})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
