//go:build !sbo_omit_security && !sbo_omit_security_deps

package dashboard

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// security_scanners_osvscanner.go serves /api/security/scanners/osv-scanner, the
// guided install of the pinned osv-scanner release (v1.49.2, D-766 lifted by the
// operator). The Scanners card's osv-scanner row and the box assessment dialog both
// use it:
//
//   - GET: the pin a download fetches on this platform, whether the pinned build is
//     installed, the install job and, on a machine that may not download it, why;
//     plus the confirm token.
//   - POST {sha256}: the person's accept of the pin they saw. It starts the
//     download in the background (a pin that changed is refused, 409, with the
//     current one); the page polls GET until it ends.
//
// Owner-local (CapabilityLocal): an install is never a remote viewer's action, and
// the guard keeps an agent from posting to it. Installing is not running: the route
// does not ask for the driver's component to be selected.

type securityScannerOSVResponse struct {
	Status       dashapi.OSVScannerStatus `json:"status"`
	ConfirmToken string                   `json:"confirm_token,omitempty"`
}

func (s *Server) handleSecurityScannersOSV(w http.ResponseWriter, r *http.Request) {
	sdb := s.opts.ScannerDB
	if sdb == nil || sdb.OSVScanner == nil || sdb.InstallOSVScanner == nil {
		writeCompiledOut(w, "security.scan.osv")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, securityScannerOSVResponse{Status: sdb.OSVScanner(r.Context()), ConfirmToken: setConfirmCookie(w, r)})
	case http.MethodPost:
		if !requireConfirmToken(w, r) {
			return
		}
		var body struct {
			SHA256 string `json:"sha256"`
			// Cancel stops the running download instead.
			Cancel bool `json:"cancel"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "bad request body", http.StatusBadRequest)
			return
		}
		if body.Cancel {
			if sdb.CancelDownload == nil {
				writeCompiledOut(w, "security.scan.osv")
				return
			}
			if err := sdb.CancelDownload(r.Context(), "osv-scanner"); err != nil {
				writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "not_running", "message": err.Error()})
				return
			}
			writeJSON(w, securityScannerOSVResponse{Status: sdb.OSVScanner(r.Context())})
			return
		}
		if err := sdb.InstallOSVScanner(r.Context(), body.SHA256); err != nil {
			var changed *dashapi.OSVScannerPinChanged
			if errors.As(err, &changed) {
				writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "pin_changed", "message": changed.Error(), "sha256": changed.SHA256})
				return
			}
			writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "install_refused", "message": err.Error()})
			return
		}
		writeJSON(w, securityScannerOSVResponse{Status: sdb.OSVScanner(r.Context())})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
