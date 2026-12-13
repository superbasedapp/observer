//go:build sbo_omit_security || sbo_omit_security_deps

package dashboard

import "net/http"

// handleSecurityScannersOSV refuses: osv-scanner's guided install needs
// security.deps, which is not in this build.
func (s *Server) handleSecurityScannersOSV(w http.ResponseWriter, _ *http.Request) {
	writeCompiledOut(w, "security.deps")
}
