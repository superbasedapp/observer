//go:build !sbo_omit_security

package dashboard

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// security_cloud.go serves the Infrastructure security page's Cloud card
// (component security.cloud, security gap closure plan lane C2): the
// registered accounts and the Prowler found, the registration with its
// accept that names the account, and one scan or import a person started.
// Every write needs the confirm token, and guard rule R-165 keeps an agent
// from sending it. The account's findings are listed by the findings routes
// with ?subject_kind=cloud.

// securityCloudBodyMax bounds a POST body.
const securityCloudBodyMax = 8 << 10

// handleSecurityCloud serves GET /api/security/cloud: the card's state.
func (s *Server) handleSecurityCloud(w http.ResponseWriter, r *http.Request) {
	seam := s.opts.SecurityCloud
	if seam == nil || seam.State == nil {
		writeCompiledOut(w, "security.cloud")
		return
	}
	st, err := seam.State(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, st)
}

// securityCloudErrRows map the seam's refusals to their status, walked
// top-down; anything else is a 500.
var securityCloudErrRows = []struct {
	err    error
	status int
	code   string
}{
	{dashapi.ErrCloudNotSelected, http.StatusNotFound, "not_selected"},
	{dashapi.ErrCloudNotRegistered, http.StatusNotFound, "not_registered"},
	{dashapi.ErrCloudForeign, http.StatusUnprocessableEntity, "foreign_results"},
	{dashapi.ErrCloudBadRequest, http.StatusBadRequest, "bad_request"},
	{dashapi.ErrCloudBusy, http.StatusConflict, "busy"},
}

// cloudPost decodes one confirmed POST body into req and answers the
// seam's result or refusal.
func cloudPost[Req any](s *Server, w http.ResponseWriter, r *http.Request, call func(*dashapi.SecurityCloud) func(Req) (any, error)) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireConfirmToken(w, r) {
		return
	}
	seam := s.opts.SecurityCloud
	if seam == nil {
		writeCompiledOut(w, "security.cloud")
		return
	}
	var req Req
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, securityCloudBodyMax)).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "bad_body", "detail": err.Error()})
		return
	}
	res, err := call(seam)(req)
	if err != nil {
		var need *dashapi.CloudAcceptNeeded
		if errors.As(err, &need) {
			writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "accept_required", "accept_text": need.AcceptText})
			return
		}
		for _, row := range securityCloudErrRows {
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

// handleSecurityCloudRegister serves POST /api/security/cloud/register.
// Without the accept (the account id repeated) nothing is recorded and the
// answer is 409 accept_required with the sentence to accept.
func (s *Server) handleSecurityCloudRegister(w http.ResponseWriter, r *http.Request) {
	cloudPost(s, w, r, func(c *dashapi.SecurityCloud) func(dashapi.CloudRegisterRequest) (any, error) {
		return func(req dashapi.CloudRegisterRequest) (any, error) { return c.Register(r.Context(), req) }
	})
}

// handleSecurityCloudRemove serves POST /api/security/cloud/remove: the
// registration is withdrawn; findings stay.
func (s *Server) handleSecurityCloudRemove(w http.ResponseWriter, r *http.Request) {
	cloudPost(s, w, r, func(c *dashapi.SecurityCloud) func(dashapi.CloudRemoveRequest) (any, error) {
		return func(req dashapi.CloudRemoveRequest) (any, error) {
			return map[string]bool{"ok": true}, c.Remove(r.Context(), req)
		}
	})
}

// handleSecurityCloudScan serves POST /api/security/cloud/scan: one scan
// of a registered account with the person's own Prowler.
func (s *Server) handleSecurityCloudScan(w http.ResponseWriter, r *http.Request) {
	cloudPost(s, w, r, func(c *dashapi.SecurityCloud) func(dashapi.CloudScanRequest) (any, error) {
		return func(req dashapi.CloudScanRequest) (any, error) { return c.Scan(r.Context(), req) }
	})
}

// handleSecurityCloudImport serves POST /api/security/cloud/import: a
// Prowler OCSF results file on this machine, for a registered account.
func (s *Server) handleSecurityCloudImport(w http.ResponseWriter, r *http.Request) {
	cloudPost(s, w, r, func(c *dashapi.SecurityCloud) func(dashapi.CloudImportRequest) (any, error) {
		return func(req dashapi.CloudImportRequest) (any, error) { return c.Import(r.Context(), req) }
	})
}

// handleSecurityCloudProwler serves GET /api/security/cloud/prowler: Observer's
// own Prowler install, its progress and the sentence its accept names.
func (s *Server) handleSecurityCloudProwler(w http.ResponseWriter, r *http.Request) {
	seam := s.opts.SecurityCloud
	if seam == nil || seam.Prowler == nil {
		writeCompiledOut(w, "security.cloud")
		return
	}
	writeJSON(w, seam.Prowler(r.Context()))
}

// handleSecurityCloudProwlerInstall serves POST
// /api/security/cloud/prowler/install: without the accept nothing is
// downloaded and the answer is 409 accept_required with the sentence; with
// it the install starts in the background and GET follows it.
func (s *Server) handleSecurityCloudProwlerInstall(w http.ResponseWriter, r *http.Request) {
	if seam := s.opts.SecurityCloud; seam == nil || seam.InstallProwler == nil {
		writeCompiledOut(w, "security.cloud")
		return
	}
	cloudPost(s, w, r, func(c *dashapi.SecurityCloud) func(dashapi.ProwlerInstallRequest) (any, error) {
		return func(req dashapi.ProwlerInstallRequest) (any, error) { return c.InstallProwler(r.Context(), req) }
	})
}
