//go:build !sbo_omit_security

package dashboard

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// security_surface.go serves the Infrastructure security page's Domains
// card (component security.surface): the domains a person added, their
// proof and their last run, and the one POST that changes them or starts
// and stops a run. The seam is injected (cmd/observer); nil means the
// component is not in this build.

// securitySurfaceBodyMax bounds a POST body.
const securitySurfaceBodyMax = 8 << 10

// handleSecuritySurface serves GET /api/security/surface: the card's state.
func (s *Server) handleSecuritySurface(w http.ResponseWriter, r *http.Request) {
	seam := s.opts.SecuritySurface
	if seam == nil || seam.State == nil {
		writeCompiledOut(w, "security.surface")
		return
	}
	writeJSON(w, seam.State(r.Context()))
}

// securitySurfaceErrRows map the seam's refusals to their status, walked
// top-down; anything else is a 500.
var securitySurfaceErrRows = []struct {
	err    error
	status int
	code   string
}{
	{dashapi.ErrSurfaceNotSelected, http.StatusNotFound, "not_selected"},
	{dashapi.ErrSurfaceBadRequest, http.StatusBadRequest, "refused"},
	{dashapi.ErrSurfaceBusy, http.StatusConflict, "busy"},
}

// handleSecuritySurfaceAction serves POST /api/security/surface/action: a
// change, a proof check, a run or a stop the person made on the card. It
// needs the confirm token like every security write, and guard rule R-165
// keeps an agent from sending it: a person starts every run.
func (s *Server) handleSecuritySurfaceAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireConfirmToken(w, r) {
		return
	}
	seam := s.opts.SecuritySurface
	if seam == nil || seam.Action == nil {
		writeCompiledOut(w, "security.surface")
		return
	}
	var req dashapi.SurfaceAction
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securitySurfaceBodyMax)).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad_body", "detail": err.Error()})
		return
	}
	res, err := seam.Action(r.Context(), req)
	if err != nil {
		for _, row := range securitySurfaceErrRows {
			if errors.Is(err, row.err) {
				writeJSONStatus(w, row.status, map[string]string{"error": row.code, "detail": err.Error()})
				return
			}
		}
		writeErr(w, err)
		return
	}
	writeJSON(w, res)
}
